"""Design values of R-012: what adding an application and moving a machine edit."""

from __future__ import annotations

import ipaddress
import re
import subprocess

from lib.ssot import load_facts
from tests.test_design_values import ROOT, design_value

ADDRESS = re.compile(r"(?<![0-9.])(?:\d{1,3}\.){3}\d{1,3}(?![0-9.])")
# Not code a host or a release runs: the inventory, what is generated from it, tests and prose.
NOT_CODE = ("facts.yaml", "names.json", "tests/", "docs/", "formal/")


def test_an_application_with_its_own_role_adds_secrets_to_the_pipeline() -> None:
    # canary is the application that has its own AppRole today: what names it is what the
    # next such application adds.
    wanted = re.compile(r"secrets\.((?:STAGING|PROD)_CANARY_(?:ROLE|SECRET)_ID)\b")
    names, files = set(), set()
    for workflow in (ROOT / ".github/workflows").glob("*.yml"):
        if found := wanted.findall(workflow.read_text(encoding="utf-8")):
            names.update(found)
            files.add(workflow.name)
    assert len(names) == design_value("github_secrets_added_for_a_new_application")
    assert len(files) == design_value("pipeline_files_edited_for_a_new_application")


def test_no_code_file_holds_the_address_of_a_machine() -> None:
    addresses = {
        ipaddress.ip_address(machine[key])
        for machine in load_facts()["machines"].values()
        for key in ("ip", "lan_ip", "wg_ip")
        if machine.get(key)
    }
    listed = subprocess.run(
        ["git", "ls-files", "-z"], cwd=ROOT, capture_output=True, text=True, check=True
    ).stdout
    holding = []
    for name in listed.split("\0"):
        path = ROOT / name
        if not name or name.startswith(NOT_CODE) or name.endswith(".md") or not path.is_file():
            continue
        found = set()
        for token in ADDRESS.findall(path.read_text(encoding="utf-8", errors="ignore")):
            try:
                found.add(ipaddress.ip_address(token))
            except ValueError:
                continue
        # A compose file holds no private address at all, whether a machine has it today or not.
        fixed = {a for a in found if a.is_private and not a.is_loopback and not a.is_unspecified}
        if found & addresses or (path.name == "compose.yaml" and fixed):
            holding.append(name)
    assert len(holding) == design_value("code_files_that_hold_a_machine_address"), holding
