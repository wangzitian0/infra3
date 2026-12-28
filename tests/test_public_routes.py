"""Public routes: each one gets a watchdog probe, and the probe reaches the alert runner."""

from __future__ import annotations

import copy
import shutil
import sys
from pathlib import Path

import pytest

from lib.formal.extractors.monitoring import extract_monitoring_and_watchdog_facts
from lib.names import build_names_table
from lib.ssot import FACTS_PATH, load_facts

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "services" / "otlp"))


def _facts(routes: list[str]) -> dict:
    facts = copy.deepcopy(load_facts(FACTS_PATH))
    facts["public_routes"] = routes
    return facts


def test_each_public_route_gets_a_probe_for_its_host_and_env() -> None:
    facts = _facts(["canary:staging", "otlp"])
    table = build_names_table(facts)
    app_host = table["instances"]["canary:staging"]["domain"]
    store_host = f"{facts['shared']['otlp']['public_label']}.{facts['domain']}"
    assert table["public_route_probes"].split(",") == [
        f"canary:staging|https://{app_host}/|staging",
        f"otlp|https://{store_host}/|production",
    ]


def test_a_public_route_without_a_host_is_rejected() -> None:
    with pytest.raises(ValueError, match="names no shared service or app"):
        build_names_table(_facts(["nothing:staging"]))


def test_a_staging_probe_does_not_page_like_production() -> None:
    import alert_runner

    specs = alert_runner.build_probe_specs(
        {
            "INTERNAL_DOMAIN": "in.example.invalid",
            "PUBLIC_ROUTE_PROBES": "a:staging|https://a.example.invalid/|staging,"
            "b|https://b.example.invalid/",
        }
    )
    public = {s["name"]: (s["env"], s["severity"]) for s in specs if s["is_public"]}
    assert public == {"a:staging": ("staging", "P2"), "b": ("production", "P0")}


def test_routes_whose_probes_never_reach_the_runner_count_as_unwatched(tmp_path: Path) -> None:
    for rel in ("facts.yaml", "names.json", "production.json"):
        shutil.copy2(REPO_ROOT / rel, tmp_path / rel)
    for d in ("services", "stacks", "scripts", ".github"):
        shutil.copytree(
            REPO_ROOT / d,
            tmp_path / d,
            ignore=shutil.ignore_patterns("__pycache__", ".terraform"),
        )
    facts = load_facts(tmp_path / "facts.yaml")

    def unwatched() -> int:
        return extract_monitoring_and_watchdog_facts(
            tmp_path, facts, production_path=tmp_path / "production.json"
        )["unmonitored_dag_terminal_count"]

    watched = unwatched()
    platform = tmp_path / "stacks" / "20-platform" / "main.tf"
    text = platform.read_text(encoding="utf-8")
    platform.write_text(text.replace("local.names.public_route_probes", '""'), encoding="utf-8")
    assert facts["public_routes"]
    assert unwatched() == watched + len(facts["public_routes"])
