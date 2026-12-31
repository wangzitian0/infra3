"""Regression tests for #316: stacks/30-apps derives app_compose_files dynamically."""

from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

import yaml

from lib.names import build_names_table
from lib.repo_reading.env_deploy import _deployments

ROOT = Path(__file__).resolve().parents[1]


def test_issue316_no_literal_app_compose_map_in_30_apps() -> None:
    proc = subprocess.run(
        [
            "git",
            "-C",
            str(ROOT),
            "grep",
            "-nE",
            r'^\s+(rustfs|canary)\s+= "services/',
            "stacks/30-apps",
            "modules/stack",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 1
    assert proc.stdout == ""


def test_issue316_adding_app_to_facts_and_services_auto_includes_in_both_stacks(
    tmp_path: Path,
) -> None:
    # Copy minimal declarative inputs without modifying stacks/30-apps/*.
    shutil.copytree(ROOT / "stacks" / "30-apps", tmp_path / "stacks" / "30-apps")
    shutil.copytree(ROOT / "modules" / "stack", tmp_path / "modules" / "stack")
    for app in ("rustfs", "canary"):
        dst = tmp_path / "services" / app
        dst.mkdir(parents=True)
        shutil.copy2(ROOT / "services" / app / "compose.yaml", dst / "compose.yaml")

    facts = yaml.safe_load((ROOT / "facts.yaml").read_text(encoding="utf-8"))
    facts["apps"]["widget"] = {
        "repo": "widget-app",
        "label": "widget",
        "bucket": "widget-data",
        "stores": ["postgres"],
        "envs": ["staging", "production"],
        "access": "human",
    }
    (tmp_path / "facts.yaml").write_text(yaml.safe_dump(facts), encoding="utf-8")
    names_doc = build_names_table(facts)
    (tmp_path / "names.json").write_text(json.dumps(names_doc), encoding="utf-8")

    widget_dir = tmp_path / "services" / "widget"
    widget_dir.mkdir(parents=True)
    (widget_dir / "compose.yaml").write_text(
        "services:\n  app:\n    image: ghcr.io/example/widget:v1.0.0\n",
        encoding="utf-8",
    )

    for env_sub in ("staging", "production"):
        stack = f"stacks/30-apps/{env_sub}"
        files = sorted((tmp_path / stack).glob("*.tf"))
        errors: list[str] = []
        deps = _deployments(tmp_path, stack, files, names_doc, errors)
        assert not errors, f"{stack}: {errors}"
        keys = {d.key for d in deps}
        expected_apps = {"rustfs", "canary", "widget"}
        found_apps = {k.removesuffix(f"_{env_sub}") for k in keys}
        assert expected_apps <= found_apps, f"missing apps in {stack}: {keys}"
        assert not any("finance_report" in k for k in keys)
