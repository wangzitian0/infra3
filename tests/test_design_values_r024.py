"""Design values of R-024: what a new internal machine joins, is named by and publishes."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import yaml
from jinja2 import Environment, select_autoescape

from lib.repo_reading.overlay import extract_non_gw_tailscale_hits
from lib.repo_reading.public_dns import extract_vm_public_dns_coupling_errors
from lib.ssot import load_facts
from tests.test_design_values import ROOT, design_value

# Lines that name the overlay and join no machine to it: the sandbox's purge, help and labels.
REVIEWED = {
    (
        "hosts/ubuntu102/playbook.yml",
        "- name: Unconditionally purge Tailscale from bot_os sandbox (R-024)",
    ),
    ("hosts/ubuntu102/playbook.yml", "name: tailscale"),
    (
        "hosts/ubuntu102/playbook.yml",
        "- name: Remove any residual Tailscale repo list and state directory (R-024)",
    ),
    ("hosts/ubuntu102/playbook.yml", "- /etc/apt/sources.list.d/tailscale.list"),
    ("hosts/ubuntu102/playbook.yml", "- /var/lib/tailscale"),
    (
        "lib/remote_dev.py",
        '"--host", default=None, help="Override HostName (e.g. M1-5 LAN/Tailscale IP)"',
    ),
    ("services/homer/config.yml", 'subtitle: "Cloudflare Access + Tailscale + kernel ARP sysctl"'),
    (
        "services/watchdog/worker.js",
        '"**Next:** Inspect host via L1 rescue Tunnel/Tailscale and check Worker `/status`.",',
    ),
}


def test_the_code_joins_no_machine_but_the_gateway_to_the_overlay() -> None:
    gateways = {n for n, m in load_facts()["machines"].items() if m.get("tier") == "net_gateway"}
    found = set(extract_non_gw_tailscale_hits(ROOT, gateways))
    # The host tasks are read above. Elsewhere (a shell script, a stack, a cloud-init file)
    # a new line that names the overlay counts until someone reviews it.
    listed = subprocess.run(
        ["git", "ls-files", "-z"], cwd=ROOT, capture_output=True, text=True, check=True
    ).stdout
    own = tuple(f"hosts/{name}/" for name in gateways)
    for name in listed.split("\0"):
        path = ROOT / name
        if not name or name.startswith((*own, "tests/", "docs/", "formal/")):
            continue
        # The hygiene scan names the overlay only to reject its addresses, the priors only state
        # the vendor's plan caps, and the overlay reader only searches for it.
        if name in ("lib/hygiene.py", "lib/pinned/priors.yaml", "lib/repo_reading/overlay.py"):
            continue
        if name.endswith(".md") or path.is_symlink() or not path.is_file():
            continue
        for line in path.read_text(encoding="utf-8", errors="ignore").splitlines():
            if "tailscale" in line.lower() and (name, line.strip()) not in REVIEWED:
                found.add(f"{name}: {line.strip()}")
    assert len(found) == design_value(
        "machines_besides_the_gateway_that_the_code_joins_to_the_overlay"
    ), found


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
    [content] = [
        task["ansible.builtin.copy"]["content"]
        for play in plays
        for task in play["tasks"]
        if task.get("ansible.builtin.copy", {}).get("dest")
        == "/etc/dnsmasq.d/10-infra3-internal.conf"
    ]
    # Ansible drops the newline after a block tag, as trim_blocks does.
    written = (
        Environment(trim_blocks=True, autoescape=select_autoescape())
        .from_string(content)
        .render(gw_cfg=json.loads(shown))
    )
    named = f"address=/added00.in.{facts['domain']}/10.73.1.250" in written.splitlines()
    assert named is design_value("gateway_names_every_internal_machine")


def test_no_public_dns_record_is_made_from_the_machine_list() -> None:
    errors = extract_vm_public_dns_coupling_errors(ROOT)
    assert len(errors) == design_value("public_dns_records_made_from_the_machine_list"), errors
