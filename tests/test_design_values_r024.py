"""Design values of R-024: what a new internal machine joins, is named by and publishes."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import yaml

from formal.model.extractors.ansible_hosts import extract_non_gw_tailscale_hits
from formal.model.extractors.base_dns import extract_vm_public_dns_coupling_errors
from lib.ssot import load_facts
from tests.test_design_values import ROOT, design_value


def test_the_host_code_joins_no_machine_but_the_gateway_to_the_overlay() -> None:
    gateways = {n for n, m in load_facts()["machines"].items() if m.get("tier") == "net_gateway"}
    hits = extract_non_gw_tailscale_hits(ROOT, gateways)
    assert len({hit.split("/")[1] for hit in hits}) == design_value(
        "machines_besides_the_gateway_that_the_code_joins_to_the_overlay"
    ), hits


def test_the_gateway_names_a_machine_that_is_added_to_the_inventory(tmp_path: Path) -> None:
    plays = yaml.safe_load((ROOT / "hosts/gateway00/playbook.yml").read_text(encoding="utf-8"))
    [task] = [
        task
        for play in plays
        for task in play["tasks"]
        if task["name"] == "Load network and DNS topology from facts.yaml and names.json"
    ]
    script = task["ansible.builtin.command"]["argv"][2]
    facts = load_facts()
    facts["machines"]["added00"] = {"tier": "added", "ip": "10.73.1.250"}
    (tmp_path / "facts.yaml").write_text(yaml.safe_dump(facts), encoding="utf-8")
    (tmp_path / "names.json").write_bytes((ROOT / "names.json").read_bytes())
    host = tmp_path / "hosts/gateway00"
    host.mkdir(parents=True)
    shown = subprocess.run(
        [sys.executable, "-c", script, str(host)], capture_output=True, text=True, check=True
    ).stdout
    records = {(r["host"], r["ip"]) for r in json.loads(shown)["dns_records"]}
    named = (f"added00.in.{facts['domain']}", "10.73.1.250") in records
    assert named is design_value("gateway_names_every_internal_machine")


def test_no_public_dns_record_is_made_from_the_machine_list() -> None:
    errors = extract_vm_public_dns_coupling_errors(ROOT)
    assert len(errors) == design_value("public_dns_records_made_from_the_machine_list"), errors
