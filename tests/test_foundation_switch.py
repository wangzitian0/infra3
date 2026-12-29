"""The datacenter firewall switch is rescue plane: automation reads it, never writes it."""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import threading
from collections.abc import Iterator
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

from formal.model.extractors.rescue_boundary import _iac_reach_into_rescue

ROOT = Path(__file__).resolve().parents[1]
RUN_SH = ROOT / "stacks" / "00-foundation" / "run.sh"

# One healthy guest, so that only the switch decides the result.
FACTS = "machines:\n  vm:\n    ip: 10.0.0.7\n    tier: app\n    boot_order: 2\n    keep: true\n"
GUEST = {
    "firewall/options": {
        "enable": 1,
        "macfilter": 1,
        "ipfilter": 1,
        "policy_in": "DROP",
        "policy_out": "DROP",
    },
    "firewall/rules": [{"pos": 0}],
    "firewall/ipset/ipfilter-net0": [{"cidr": "10.0.0.7"}],
    "config": {"onboot": 1, "startup": "order=2"},
}


class _Pve(BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        self.server.seen.append(self.path)
        if self.path == "/api2/json/cluster/firewall/options":
            status, data = self.server.switch
        else:
            status, data = 200, GUEST[self.path.split("/qemu/1007/")[1]]
        body = json.dumps({"data": data}).encode()
        self.send_response(status)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args) -> None:
        pass


@pytest.fixture
def pve() -> Iterator[ThreadingHTTPServer]:
    server = ThreadingHTTPServer(("127.0.0.1", 0), _Pve)
    server.seen, server.switch = [], (200, {"enable": 1})
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield server
    server.shutdown()
    server.server_close()


def _verify(tmp_path: Path, pve: ThreadingHTTPServer) -> subprocess.CompletedProcess[str]:
    """Run the real shell function from run.sh against the stub API."""
    found = re.search(
        r"^verify_pve_vm_firewalls\(\) \{\n.*?\nPY\n\}\n", RUN_SH.read_text("utf-8"), re.M | re.S
    )
    assert found, "verify_pve_vm_firewalls not found in run.sh"
    (tmp_path / "facts.yaml").write_text(FACTS, encoding="utf-8")
    env = {
        "PATH": f"{Path(sys.executable).parent}{os.pathsep}{os.environ['PATH']}",
        "REPO_ROOT": str(tmp_path),
        "TF_VAR_pve_api_endpoint": f"http://127.0.0.1:{pve.server_port}/api2/json",
        "TF_VAR_pve_api_token": "stub",
        "TF_VAR_pve_node_name": "node",
        "no_proxy": "127.0.0.1",
    }
    script = f"set -euo pipefail\n{found[0]}verify_pve_vm_firewalls strict\n"
    return subprocess.run(
        ["bash", "-c", script], env=env, capture_output=True, text=True, timeout=60
    )


def test_a_switch_that_is_on_passes(tmp_path: Path, pve: ThreadingHTTPServer) -> None:
    run = _verify(tmp_path, pve)
    assert run.returncode == 0, run.stderr
    assert "PASS: datacenter firewall switch is on" in run.stdout
    assert "/api2/json/cluster/firewall/options" in pve.seen


# 1798000000 is what PVE stores for a temporary enable that lapses.
@pytest.mark.parametrize("options", [{}, {"enable": 0}, {"enable": 1798000000}])
def test_a_switch_that_is_not_on_fails(
    tmp_path: Path, pve: ThreadingHTTPServer, options: dict
) -> None:
    pve.switch = (200, options)
    run = _verify(tmp_path, pve)
    assert run.returncode == 1
    assert "datacenter: the firewall switch is not on" in run.stderr


def test_an_unreadable_switch_fails_and_says_which_grant_is_missing(
    tmp_path: Path, pve: ThreadingHTTPServer
) -> None:
    pve.switch = (403, None)
    run = _verify(tmp_path, pve)
    assert run.returncode == 1
    assert "needs Sys.Audit on /" in run.stderr
    # The guests are still checked and reported.
    assert "PASS: PVE firewall & boot order active on vm" in run.stdout


@pytest.mark.parametrize(
    ("kind", "body", "outside"),
    [
        ("proxmox_virtual_environment_firewall_rules", 'node_name = "n"', True),
        ("proxmox_virtual_environment_firewall_rules", "", True),
        ("proxmox_virtual_environment_firewall_ipset", 'name = "x"', True),
        ("proxmox_firewall_alias", "vm_id = null", True),
        ("proxmox_virtual_environment_cluster_firewall", "enabled = true", True),
        ("proxmox_virtual_environment_firewall_rules", 'node_name = "n"\n  vm_id = 101', False),
        ("proxmox_virtual_environment_firewall_ipset", "container_id = 7", False),
    ],
)
def test_host_and_datacenter_firewall_resources_are_outside_iac(
    tmp_path: Path, kind: str, body: str, outside: bool
) -> None:
    tf = tmp_path / "stacks" / "x" / "main.tf"
    tf.parent.mkdir(parents=True)
    tf.write_text(f'resource "{kind}" "r" {{\n  {body}\n}}\n', encoding="utf-8")
    assert bool(_iac_reach_into_rescue(tmp_path)) is outside
