"""While the platform moves to another domain, every internal name answers under both."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path
from typing import Any

import yaml

ROOT = Path(__file__).resolve().parents[1]
TASK = "Load network and DNS topology from facts.yaml and names.json"


def _facts() -> dict[str, Any]:
    return yaml.safe_load((ROOT / "facts.yaml").read_text(encoding="utf-8"))


def _gateway_config(tmp_path: Path, facts: dict[str, Any]) -> dict[str, Any]:
    """Run the program the gateway playbook runs, on the given facts."""
    (tmp_path / "facts.yaml").write_text(yaml.safe_dump(facts), encoding="utf-8")
    (tmp_path / "names.json").write_bytes((ROOT / "names.json").read_bytes())
    playbook_dir = tmp_path / "hosts" / "gateway00"
    playbook_dir.mkdir(parents=True)
    play = yaml.safe_load((ROOT / "hosts/gateway00/playbook.yml").read_text(encoding="utf-8"))[0]
    task = next(t for t in play["tasks"] if t.get("name") == TASK)
    code = task["ansible.builtin.command"]["argv"][2]
    run = subprocess.run(
        [sys.executable, "-c", code, str(playbook_dir)], capture_output=True, text=True, check=True
    )
    return json.loads(run.stdout)


def test_every_internal_name_also_answers_under_the_second_zone(tmp_path: Path) -> None:
    facts = _facts() | {"domain_alias": "second.example"}
    cfg = _gateway_config(tmp_path, facts)
    first, second = f"in.{facts['domain']}", "in.second.example"
    assert cfg["internal_zones"] == [first, second]
    records = {r["host"]: r["ip"] for r in cfg["dns_records"]}

    def under(zone: str) -> dict[str, str]:
        return {h.removesuffix(zone): ip for h, ip in records.items() if h.endswith(f".{zone}")}

    under_first = under(first)
    assert under_first and under_first == under(second)
    assert len(records) == 2 * len(under_first)


def test_without_a_second_zone_only_the_domain_answers(tmp_path: Path) -> None:
    facts = _facts()
    facts.pop("domain_alias", None)
    cfg = _gateway_config(tmp_path, facts)
    assert cfg["internal_zones"] == [f"in.{facts['domain']}"]
    assert all(r["host"].endswith(f".in.{facts['domain']}") for r in cfg["dns_records"])
