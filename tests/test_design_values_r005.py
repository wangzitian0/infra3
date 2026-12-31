"""R-005: what the OpenTofu stacks declare against the rescue plane."""

from __future__ import annotations

import re
from pathlib import Path

from formal.model.parsers import hcl_unquote, load_hcl_file
from tests.test_design_values import ROOT, design_value

# The tailnet, and the node's or the datacenter's network, firewall, DNS, hosts file and SDN.
HOST_LEVEL = re.compile(
    r"^(tailscale(_|$)|proxmox_(virtual_environment_)?(network_|node_firewall|cluster_firewall|dns|hosts|sdn_))"
)
# A firewall resource of this kind is a guest's only when it names one; else it is the host's.
GUEST_OR_HOST = re.compile(r"^proxmox_(virtual_environment_)?firewall_(rules|ipset|alias)$")


def _reaching_the_rescue_layer(root: Path) -> list[str]:
    found = []
    for tf in sorted([*root.glob("stacks/**/*.tf"), *root.glob("modules/**/*.tf")]):
        if ".terraform" in tf.parts:
            continue
        ast = load_hcl_file(tf)
        for block in (*(ast.get("resource") or ()), *(ast.get("provider") or ())):
            for raw, body in block.items():
                kind = str(hcl_unquote(raw))
                if HOST_LEVEL.match(kind):
                    found.append(f"{tf.name}: {kind}")
                elif GUEST_OR_HOST.match(kind):
                    found += [
                        f"{tf.name}: {kind}.{hcl_unquote(name)}"
                        for name, spec in body.items()
                        if all(spec.get(k) in (None, "null") for k in ("vm_id", "container_id"))
                    ]
    return found


def test_the_stacks_declare_nothing_of_the_rescue_plane() -> None:
    assert len(_reaching_the_rescue_layer(ROOT)) == design_value(
        "iac_resources_that_reach_the_rescue_layer"
    )


def test_a_declared_tailnet_or_host_firewall_is_counted(tmp_path: Path) -> None:
    stack = tmp_path / "stacks" / "x"
    stack.mkdir(parents=True)
    (stack / "main.tf").write_text(
        'resource "tailscale_acl" "a" {\n  acl = "{}"\n}\n'
        'resource "proxmox_virtual_environment_dns" "d" {\n  node_name = "n"\n}\n'
        'resource "proxmox_virtual_environment_firewall_rules" "host" {\n  node_name = "n"\n}\n'
        'resource "proxmox_virtual_environment_firewall_rules" "guest" {\n  vm_id = 1\n}\n',
        encoding="utf-8",
    )
    assert len(_reaching_the_rescue_layer(tmp_path)) == 3
