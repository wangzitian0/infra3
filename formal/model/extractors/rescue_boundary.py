"""Stage 1 sensors for the plane boundary (R-005, R-016) and the not-built list (also R-020).

A sensor can show that the boundary is broken, never that it is kept. What nothing here can
prove is declared as not built (PENDING), so it reads so on the status board.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from formal.engine.modules import load_modules
from formal.engine.registry import RepoIR
from formal.model.parsers import hcl_unquote, load_hcl_file

# Requirements the owner asked for that nothing on the repository can prove yet.
NOT_BUILT = {
    ("R-005", "V-M2-05"): "not built: no live reading of IaC credential grants yet",
    ("R-016", "V-M2-10"): "not built: no recorded rebuild of the three planes",
    ("R-020", "V-M2-10"): "not built: no recorded routine of the agent using the To Do app",
}
# Node network, node or datacenter firewall, and the tailnet: none of these is IaC.
_OUTSIDE_IAC_RE = re.compile(
    r"^(tailscale(_|$)|proxmox_(virtual_environment_)?(network_|node_firewall|cluster_firewall))"
)
# These are IaC only when bound to one guest: without one they set host or datacenter rules.
_GUEST_FIREWALL_RE = re.compile(r"^proxmox_(virtual_environment_)?firewall_(rules|ipset|alias)$")


def _outside_iac(kind: str, block: Any) -> list[str]:
    """Names of what one `resource` or `provider` block reaches outside the IaC boundary."""
    if _OUTSIDE_IAC_RE.match(kind):
        return [kind]
    if not _GUEST_FIREWALL_RE.match(kind):
        return []
    return [
        f"{kind}.{hcl_unquote(name)} has no vm_id or container_id"
        for name, body in block.items()
        if all(body.get(key) in (None, "null") for key in ("vm_id", "container_id"))
    ]


def _iac_reach_into_rescue(root: Path) -> list[str]:
    path = root / "formal" / "pinned" / "modules.yaml"
    doc = load_modules(path) if path.is_file() else load_modules()
    rescue = {s for s, d in doc["strata"].items() if d.get("plane") == "rescue"}
    hits = [
        f"{u['id']} owns {p}"
        for u in doc["units"]
        if u["stratum"] in rescue
        for p in u["owned_paths"]
        if p.startswith(("stacks/", "modules/"))
    ]
    for tf in sorted([*root.glob("stacks/**/*.tf"), *root.glob("modules/**/*.tf")]):
        if ".terraform" in tf.parts:
            continue
        rel = tf.relative_to(root).as_posix()
        try:
            ast = load_hcl_file(tf)
        except ValueError as exc:
            hits.append(f"{rel}: {exc}")
            continue
        for block in (*(ast.get("resource") or ()), *(ast.get("provider") or ())):
            for raw, body in block.items():
                hits.extend(f"{rel}: {hit}" for hit in _outside_iac(str(hcl_unquote(raw)), body))
    return hits


def extract_rescue_boundary(ir: RepoIR, facts: dict[str, Any], root: Path) -> None:
    ir.pending_gates.update(NOT_BUILT)
    reach = _iac_reach_into_rescue(root)
    ir.scalar_bindings["iac_declares_rescue_reach"] = bool(reach)
    if reach:
        ir.fail_context[("R-005", "V-M2-05")] = f"IaC reaches outside its boundary: {reach}"
    if not (root / "hosts").is_dir():
        return
    missing = [
        name
        for name in sorted(facts.get("machines") or {})
        if not (root / "hosts" / name / "playbook.yml").is_file()
    ]
    ir.scalar_bindings["machine_without_converge_code"] = bool(missing)
    if missing:
        ir.fail_context[("R-016", "V-M2-10")] = f"machines without converge code: {missing}"
