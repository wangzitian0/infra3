"""Design values of R-012: what adding an application and moving a machine edit."""

from __future__ import annotations

import ipaddress
import json
import re
import subprocess
import sys
from pathlib import Path

from lib.ssot import load_facts
from tests.test_design_values import ROOT, design_value

ADDRESS = re.compile(r"(?<![0-9.])(?:\d{1,3}\.){3}\d{1,3}(?![0-9.])")
# Not code a host or a release runs: the inventory, what is generated from it, tests and prose.
NOT_CODE = ("facts.yaml", "names.json", "tests/", "docs/", "formal/")
SECRET = re.compile(r"\bsecrets(?:\.|\[\s*')([A-Za-z_]\w*)")
NO_APPLICATION = {
    "STAGING_RUSTFS_ROLE_ID",
    "STAGING_RUSTFS_SECRET_ID",
    "PROD_RUSTFS_ROLE_ID",
    "PROD_RUSTFS_SECRET_ID",
    # The portal is part of the platform: its stack takes its own role.
    "PROD_PORTAL_ROLE_ID",
    "PROD_PORTAL_SECRET_ID",
    "VAULT_ROLE_ID",
    "VAULT_SECRET_ID",
}


def test_an_application_with_its_own_role_adds_secrets_to_the_pipeline(tmp_path: Path) -> None:
    # What a workflow takes for one application: a secret that is named for an application of
    # the inventory, or an AppRole secret that is not on the list of those no application owns.
    apps = {name.upper() for name in load_facts()["apps"]} - {"RUSTFS", "PORTAL"}
    names, files = set(), set()
    for workflow in (ROOT / ".github/workflows").glob("*.yml"):
        for secret in SECRET.findall(workflow.read_text(encoding="utf-8")):
            role = secret.endswith(("ROLE_ID", "SECRET_ID")) and secret not in NO_APPLICATION
            if role or any(app in secret for app in apps):
                names.add(secret)
                files.add(workflow.name)
    assert len(names) == design_value("github_secrets_added_for_a_new_application")
    assert len(files) == design_value("pipeline_files_edited_for_a_new_application")
    # Whatever the secrets are called, the release asks for them: an added application that
    # brings none is refused.
    (tmp_path / "names.json").write_text(
        json.dumps({"instances": {"added:staging": {"app": "added", "env": "staging"}}}),
        encoding="utf-8",
    )
    (tmp_path / "services/added").mkdir(parents=True)
    (tmp_path / "services/added/compose.yaml").write_text("services: {}\n", encoding="utf-8")
    run = subprocess.run(
        [sys.executable, str(ROOT / ".github/actions/iac/approle_creds.py"), "staging"],
        cwd=tmp_path,
        env={},
        capture_output=True,
        text=True,
    )
    refused = run.returncode != 0 and "added" in run.stderr
    assert refused is (design_value("github_secrets_added_for_a_new_application") > 0), run.stderr


def test_no_code_file_holds_the_address_of_a_machine() -> None:
    facts = load_facts()
    # Of the machines, and of what the networks reserve for one (the hypervisor, the router).
    held = [
        machine[key]
        for machine in facts["machines"].values()
        for key in ("ip", "lan_ip", "wg_ip")
        if machine.get(key)
    ]
    for network in facts["networks"].values():
        if isinstance(network, dict):
            held += [*network.get("reserved", {}).values(), *network.get("peers", {}).values()]
            held += [network["gateway"]] if "gateway" in network else []
    addresses = {ipaddress.ip_address(address) for address in held}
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
