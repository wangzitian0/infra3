"""Stage 1 RepoIR container plus pure inventory flow and capacity extractors."""

from __future__ import annotations

import ast
import ipaddress
import json
import re
import subprocess
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator, model_validator

from lib.ssot import (
    FOLLOW_MAIN_TIERS,
    PRODUCTION_PATH,
    REPO_ROOT,
    REQUIRED_KEEP_TIERS,
    VALID_TIERS,
    all_deploy_ctrl_endpoints,
    compute_disk_summary,
    compute_ram_summary,
    is_strict_int,
    machines_by_tier,
    prod_s3_endpoint,
    shared_endpoint,
    vps_canary_allowlist,
)

_REQUIRED_POS_CAP_KEYS = (
    "host_ram_gb",
    "ops00_ram_gb",
    "ops00_disk_gib",
    "total_ram_gb",
    "cluster_vcpu_limit",
    "thin_pool_gib",
    "host_backup_disk_gib",
)
EDGE_KINDS = (
    "ssh_edge",
    "any_flow_edge",
    "prod_s3_edge",
    "bao_edge",
    "ctrl_edge",
    "non_telemetry_data_edge",
)
_UNSET = object()


def _eval_const_expr(node: ast.AST) -> Any:
    """Return constant bool/int/str value if node is compile-time constant, else _UNSET."""
    if isinstance(node, ast.Constant):
        return node.value
    if isinstance(node, ast.UnaryOp):
        sub = _eval_const_expr(node.operand)
        if sub is _UNSET:
            return _UNSET
        if isinstance(node.op, ast.Not):
            return not sub
        if isinstance(node.op, ast.USub) and isinstance(sub, (int, float)):
            return -sub
        if isinstance(node.op, ast.UAdd) and isinstance(sub, (int, float)):
            return +sub
    if isinstance(node, ast.BoolOp):
        vals = [_eval_const_expr(v) for v in node.values]
        if any(v is _UNSET for v in vals):
            return _UNSET
        return all(vals) if isinstance(node.op, ast.And) else any(vals)
    if isinstance(node, ast.IfExp):
        b1 = _eval_const_expr(node.body)
        b2 = _eval_const_expr(node.orelse)
        if b1 is not _UNSET and b2 is not _UNSET and b1 == b2 and type(b1) is type(b2):
            return b1
    if (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Name)
        and node.func.id in {"bool", "int"}
        and len(node.args) == 1
        and not node.keywords
    ):
        arg = _eval_const_expr(node.args[0])
        if arg is not _UNSET:
            return bool(arg) if node.func.id == "bool" else int(arg)
    return _UNSET


def _is_bindings_container(node: ast.AST) -> bool:
    return (isinstance(node, ast.Name) and node.id in {"b", "scalar_bindings"}) or (
        isinstance(node, ast.Attribute) and node.attr == "scalar_bindings"
    )


@dataclass
class RepoIR:
    """Strongly-typed repository fact snapshot fed directly into Z3 World bindings."""

    facts: dict[str, Any]
    priors: dict[str, Any]
    scalar_bindings: dict[str, bool | int] = field(default_factory=dict)
    assumed_facts: dict[str, str] = field(default_factory=dict)
    proxy_facts: set[str] = field(default_factory=set)
    live_facts: dict[str, str] = field(default_factory=dict)
    flow_edges_by_kind: dict[str, dict[tuple[str, str], str]] = field(
        default_factory=lambda: {k: {} for k in EDGE_KINDS}
    )
    pending_gates: dict[tuple[str, str], str] = field(default_factory=dict)
    extraction_errors: dict[tuple[str, str], list[str]] = field(default_factory=dict)
    pass_summaries: dict[tuple[str, str], str] = field(default_factory=dict)
    fail_context: dict[tuple[str, str], str] = field(default_factory=dict)

    def assume(self, symbol: str, value: bool | int, reason: str) -> None:
        """Bind a placeholder literal explicitly as ASSUMED (never silently reported as PASS)."""
        if not reason.strip():
            raise ValueError(f"assumed literal {symbol!r} requires a non-empty reason")
        self.scalar_bindings[symbol] = value
        self.assumed_facts[symbol] = reason.strip()

    def proxy(self, symbol: str, value: bool | int, reason: str) -> None:
        """Bind a value computed from something weaker than the law asks for (also ASSUMED)."""
        self.assume(symbol, value, reason)
        self.proxy_facts.add(symbol)


def detect_untracked_ir_literals(
    paths: tuple[Path, ...] | None = None,
) -> list[str]:
    """Fail closed if any constant literal binding or helper return key bypasses RepoIR.assume()."""
    base_dir = Path(__file__).resolve().parent
    targets = paths or (
        base_dir / "ir.py",
        Path(__file__).resolve(),
        base_dir / "ir_artifacts.py",
        base_dir / "domains" / "release_train.py",
    )
    assigns: dict[str, list[tuple[str, int, Any]]] = {}
    errs: list[str] = []
    for p in targets:
        tree = ast.parse(p.read_text(encoding="utf-8"), filename=p.name)
        for node in ast.walk(tree):
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
                if _is_bindings_container(node.func.value) and node.func.attr in {
                    "update",
                    "setdefault",
                }:
                    errs.append(
                        f"{p.name}:{node.lineno}: forbidden {node.func.attr}() on scalar_bindings"
                    )
            if isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Subscript):
                if _is_bindings_container(node.target.value):
                    errs.append(
                        f"{p.name}:{node.lineno}: forbidden annotated assignment on scalar_bindings"
                    )
            if isinstance(node, ast.Assign):
                for tgt in node.targets:
                    if isinstance(tgt, ast.Subscript) and _is_bindings_container(tgt.value):
                        if isinstance(tgt.slice, ast.Constant) and isinstance(
                            tgt.slice.value, str
                        ):
                            cval = _eval_const_expr(node.value)
                            assigns.setdefault(tgt.slice.value, []).append(
                                (p.name, node.lineno, cval)
                            )
                        else:
                            cval = _eval_const_expr(node.value)
                            if cval is not _UNSET:
                                errs.append(
                                    f"{p.name}:{node.lineno}: dynamic subscript key "
                                    "assigning constant literal on scalar_bindings"
                                )
            if isinstance(node, ast.FunctionDef) and node.name.startswith("extract_"):
                ret_keys: dict[str, list[tuple[int, Any]]] = {}
                for sub in ast.walk(node):
                    if isinstance(sub, ast.Return) and isinstance(sub.value, ast.Dict):
                        for k_node, v_node in zip(sub.value.keys, sub.value.values, strict=True):
                            if (
                                isinstance(k_node, ast.Constant)
                                and isinstance(k_node.value, str)
                                and k_node.value != "present"
                            ):
                                ret_keys.setdefault(k_node.value, []).append(
                                    (sub.lineno, _eval_const_expr(v_node))
                                )
                for key_name, entries in sorted(ret_keys.items()):
                    if all(val is not _UNSET for _, val in entries):
                        distinct = {(type(val), val) for _, val in entries}
                        if len(distinct) == 1 and isinstance(entries[0][1], (bool, int)):
                            errs.append(
                                f"{p.name}:{entries[0][0]}: untracked constant key {key_name!r} "
                                f"in {node.name}(); use ir.assume()"
                            )
    for sym, locs in sorted(assigns.items()):
        if all(cval is not _UNSET for _, _, cval in locs):
            distinct = {(type(cval), cval) for _, _, cval in locs}
            if len(distinct) == 1:
                fname, lineno, _ = locs[0]
                errs.append(
                    f"{fname}:{lineno}: untracked literal binding b[{sym!r}]; "
                    "use ir.assume(symbol, value, reason)"
                )
    return errs


def record_ir_error(ir: RepoIR, law_id: str, gate: str, msg: str) -> None:
    ir.extraction_errors.setdefault((law_id, gate), []).append(msg)


class _AppPin(BaseModel):
    version: str
    images: dict[str, str] = Field(min_length=1)

    @field_validator("version")
    @classmethod
    def _check_ver(cls, v: str) -> str:
        if not re.match(r"^v\d+\.\d+\.\d+\Z", v):
            raise ValueError("version must match vX.Y.Z")
        return v

    @field_validator("images")
    @classmethod
    def _check_digests(cls, imgs: dict[str, str]) -> dict[str, str]:
        for comp, digest in imgs.items():
            if not re.match(r"^sha256:[0-9a-f]{64}\Z", digest):
                raise ValueError(f"images.{comp} must be a sha256:<64-hex> digest")
        return imgs


class _ProductionPin(BaseModel):
    model_config = ConfigDict(extra="forbid")
    train: str
    iac: str
    apps: dict[str, _AppPin]

    @model_validator(mode="before")
    @classmethod
    def _reject_legacy_and_extra(cls, data: Any) -> Any:
        if isinstance(data, dict):
            if "hosts" in data:
                raise ValueError("legacy 'hosts' key is retired; use single 'iac' field (R-018)")
            extra = sorted(set(data) - {"train", "iac", "apps"})
            if extra:
                raise ValueError(f"unexpected keys: {extra}")
        return data

    @field_validator("train")
    @classmethod
    def _check_train(cls, v: str) -> str:
        if not re.match(r"^train-\d+\.\d+\.\d+\Z", v):
            raise ValueError(f"'train' must match train-X.Y.Z (got {v!r})")
        return v

    @field_validator("iac")
    @classmethod
    def _check_iac(cls, v: str) -> str:
        if not re.match(r"^[0-9a-f]{40}\Z", v):
            raise ValueError(f"'iac' must be a 40-char hex commit SHA (got {v!r})")
        return v


def _ancestry_target_ref(git_root: Path) -> str:
    for ref in ("refs/remotes/origin/main", "refs/heads/main", "HEAD"):
        chk = subprocess.run(
            ["git", "-C", str(git_root), "rev-parse", "--verify", "--quiet", ref],
            capture_output=True,
            text=True,
        )
        if chk.returncode == 0:
            return ref
    return "HEAD"


def validate_production_json(
    path: Path = PRODUCTION_PATH, *, repo_root: Path | None = None
) -> list[str]:
    if not path.is_file():
        return [f"missing {path}"]
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        return [f"invalid JSON in {path}: {exc}"]
    try:
        pin = _ProductionPin.model_validate(raw)
    except ValidationError as exc:
        return [
            f"production.json {'.'.join(str(x) for x in e['loc'])}: {e['msg']}"
            for e in exc.errors()
        ]
    git_root = (
        repo_root if repo_root is not None else (REPO_ROOT if path == PRODUCTION_PATH else None)
    )
    if git_root is not None and (git_root / ".git").exists():
        cat = subprocess.run(
            ["git", "-C", str(git_root), "cat-file", "-t", pin.iac],
            capture_output=True,
            text=True,
        )
        if cat.returncode != 0 or cat.stdout.strip() != "commit":
            return [f"production.json 'iac' commit {pin.iac} not found in git history"]
        target = _ancestry_target_ref(git_root)
        anc = subprocess.run(
            ["git", "-C", str(git_root), "merge-base", "--is-ancestor", pin.iac, target],
            capture_output=True,
            text=True,
        )
        if anc.returncode != 0:
            return [f"production.json 'iac' commit {pin.iac} is not an ancestor of {target}"]
    return []


def extract_flows(ir: RepoIR, *, r028_confirmed: bool = False) -> None:
    facts = ir.facts
    machines = facts.get("machines") or {}
    pool = [n for n, m in machines.items() if isinstance(m, dict) and not m.get("external")]
    lan_net = ipaddress.ip_network(facts["networks"]["lan"]["cidr"])
    reserved_lan = set((facts["networks"]["lan"].get("reserved") or {}).values())
    canary_allow = vps_canary_allowlist(facts)
    bao_host, bao_port = shared_endpoint(facts, "bao")
    s3_host, s3_port = prod_s3_endpoint(facts)
    ctrl_eps = set(all_deploy_ctrl_endpoints(facts))
    net_gws = set(machines_by_tier(facts, "net_gateway"))
    prod_hosts = set(machines_by_tier(facts, "prod_app"))
    data_hosts = set(machines_by_tier(facts, "shared_data"))
    nonprod_and_bot = set(machines_by_tier(facts, FOLLOW_MAIN_TIERS))
    bot_hosts = set(machines_by_tier(facts, "bot_sandbox"))
    vps_hosts = set(machines_by_tier(facts, "external_vps"))
    allowed_data_ports: dict[str, set[int]] = {}
    for key in ("otlp", "analytics"):
        if key in (facts.get("shared") or {}):
            h, p = shared_endpoint(facts, key)
            allowed_data_ports.setdefault(h, set()).add(p)

    b = ir.scalar_bindings
    b["pool_outbound_tcp25_allowed"] = False
    ir.assume("inbound_wan_port_count", 0, "L1 home router WAN port table outside IaC (R-010)")
    ir.assume(
        "host_accepts_public_ipv6_ra",
        False,
        "L1 PVE host accept_ra=0 sysctl outside IaC (R-010)",
    )
    b["reverse_prod_or_data_to_nonprod"] = False
    b["inbound_to_bot_sandbox"] = False
    b["vps_flow_exceeds_canary_allowlist"] = False
    b["home_runtime_depends_on_vps"] = False
    b["vps_federation_enabled_in_facts"] = False
    ir.assume(
        "ts_gw_reaches_host_or_ops",
        False,
        "Tailscale ACL policy managed in Tailscale admin console (R-011)",
    )
    ir.assume(
        "home_lan_device_reaches_ops",
        False,
        "L1 out-of-pool <ops00-vmid>.fw managed outside IaC (R-005, R-011)",
    )

    has_out_inet_deny25 = False
    r09_bad: list[str] = []
    r11_bad: list[str] = []
    for idx, flow in enumerate(facts.get("flows") or ()):
        src, dst = flow.get("from"), flow.get("to")
        ports, deny_ports = flow.get("ports"), flow.get("deny_ports", ())
        enabled, phase = flow.get("enabled", True), flow.get("phase")
        if (
            not isinstance(ports, list)
            or not ports
            or not all(is_strict_int(p) and 1 <= p <= 65535 for p in ports)
        ):
            record_ir_error(
                ir,
                "R-011",
                "V-M2-01",
                f"flow[{idx}]: ports must be a non-empty list of valid integer ports",
            )
            continue
        if src not in machines and src != "all_vms":
            record_ir_error(ir, "R-011", "V-M2-01", f"flow[{idx}]: unknown source {src!r}")
            continue
        if dst not in machines and dst != "internet":
            detail = f"flow[{idx}]: unknown destination {dst!r}"
            if enabled:
                try:
                    if ipaddress.ip_network(str(dst), strict=False).overlaps(lan_net):
                        detail = f"flow[{idx}]: forbidden flow overlapping LAN {dst!r}"
                        r11_bad.append(detail)
                except ValueError:
                    # Non-CIDR unknown symbolic destination; still rejected unconditionally below.
                    pass
            record_ir_error(ir, "R-011", "V-M2-01", detail)
            continue
        if not enabled:
            continue
        if dst in reserved_lan:
            r11_bad.append(f"flow[{idx}]: forbidden flow targeting LAN/management {dst!r}")
            continue
        if 25 in ports:
            b["pool_outbound_tcp25_allowed"] = True
        if src == "all_vms" and dst == "internet" and 25 in (deny_ports or ()) and 25 not in ports:
            has_out_inet_deny25 = True
        if dst == "internet":
            continue

        if dst in vps_hosts and src not in set(machines_by_tier(facts, "deploy_ctrl")):
            b["home_runtime_depends_on_vps"] = True
            r09_bad.append(f"enabled home runtime flow {src}->{dst} couples to external_vps")
        if src in vps_hosts:
            b["vps_federation_enabled_in_facts"] = True
            if not r028_confirmed:
                r09_bad.append(f"enabled inbound VPS flow {src}->{dst} before R-028 ratification")
            allow = canary_allow.get(dst)
            if phase != "m3_8_canary" or allow is None or not set(ports).issubset(allow):
                b["vps_flow_exceeds_canary_allowlist"] = True
                r11_bad.append(
                    f"flow[{idx}]: {src} canary flow to {dst!r}:{ports} exceeds allowlist"
                )

        sources = pool if src == "all_vms" else [str(src)]
        port_set = {int(p) for p in ports}
        lbl = f"flow({src}->{dst}:{sorted(port_set)})"
        for s_node in sources:
            if s_node == dst:
                continue
            ir.flow_edges_by_kind["any_flow_edge"][(s_node, dst)] = lbl
            if 22 in port_set:
                ir.flow_edges_by_kind["ssh_edge"][(s_node, dst)] = lbl
                if dst in net_gws:
                    r11_bad.append(f"{s_node}->gateway:{dst}:22")
            if dst == s3_host and (s3_port in port_set or 22 in port_set):
                ir.flow_edges_by_kind["prod_s3_edge"][(s_node, dst)] = lbl
            if dst == bao_host and (bao_port in port_set or 22 in port_set):
                ir.flow_edges_by_kind["bao_edge"][(s_node, dst)] = lbl
            if any(h == dst and (p in port_set or 22 in port_set) for h, p in ctrl_eps):
                ir.flow_edges_by_kind["ctrl_edge"][(s_node, dst)] = lbl
            if dst in allowed_data_ports and (port_set - allowed_data_ports[dst]):
                ir.flow_edges_by_kind["non_telemetry_data_edge"][(s_node, dst)] = lbl
                extra = sorted(port_set - allowed_data_ports[dst])
                r11_bad.append(f"{s_node}->{dst} non-telemetry ports {extra}")
            if s_node in (prod_hosts | data_hosts) and dst in nonprod_and_bot:
                b["reverse_prod_or_data_to_nonprod"] = True
                r11_bad.append(f"reverse flow {s_node}->{dst} violates one-way egress (R-011)")
            if dst in bot_hosts:
                b["inbound_to_bot_sandbox"] = True
                r11_bad.append(f"inbound flow {s_node}->{dst} into bot_sandbox")

    if not has_out_inet_deny25:
        b["pool_outbound_tcp25_allowed"] = True
    bad_ipf = [
        n
        for n, m in machines.items()
        if not m.get("external") and n not in net_gws and m.get("ipfilter") is not True
    ]
    b["non_gw_ipfilter_enabled"] = not bad_ipf
    lan_reserved = facts["networks"]["lan"].get("reserved") or {}
    gw_inner_bad = any(machines[gw].get("ipfilter") is not False for gw in net_gws)
    gw_outer_bad = any(
        not str(machines[gw].get("lan_ip") or "")
        or str(machines[gw].get("lan_ip")) != str(lan_reserved.get(gw) or "")
        for gw in net_gws
    )
    b["gw_inner_ipfilter_enabled"] = gw_inner_bad
    b["gw_outer_ipfilter_enabled"] = not gw_outer_bad
    if gw_inner_bad:
        for gw in sorted(net_gws):
            if machines[gw].get("ipfilter") is not False:
                r11_bad.append(f"gateway {gw!r} must keep inner ipfilter=false")
    if gw_outer_bad:
        for gw in sorted(net_gws):
            if not str(machines[gw].get("lan_ip") or "") or str(
                machines[gw].get("lan_ip")
            ) != str(lan_reserved.get(gw) or ""):
                r11_bad.append(f"gateway {gw!r} lan_ip mismatch with reserved LAN IP")
    if bad_ipf:
        r11_bad.append(f"missing ipfilter on {bad_ipf}")
    if r09_bad:
        ir.fail_context[("R-009", "V-M2-01")] = f"VPS decoupling violations: {r09_bad}"
    if r11_bad:
        ir.fail_context[("R-011", "V-M2-01")] = f"isolation violations: {r11_bad}"


def extract_capacity(ir: RepoIR) -> None:
    facts, priors = ir.facts, ir.priors
    cap = facts.get("capacity") or {}
    cap_errs: list[str] = []
    for key in _REQUIRED_POS_CAP_KEYS:
        val = cap.get(key)
        if not is_strict_int(val) or val <= 0:
            cap_errs.append(f"capacity.{key} must be an explicit positive integer (got {val!r})")
    if "ops00_min_ram_gb" in cap:
        cap_errs.append(
            "capacity.ops00_min_ram_gb is retired; ops00 is fixed out-of-pool overhead (R-026)"
        )
    b = ir.scalar_bindings
    if cap_errs:
        for msg in cap_errs:
            record_ir_error(ir, "R-026", "V-M2-01", msg)
        b["host_backup_disk_gib"] = (
            int(cap["host_backup_disk_gib"])
            if is_strict_int(cap.get("host_backup_disk_gib"))
            else 0
        )
        return

    machines = facts["machines"]
    ram = compute_ram_summary(facts)
    disk = compute_disk_summary(facts)
    pve_p = priors["vendor_and_platform_priors"]["proxmox_memory_and_lvm_thin"]
    b["host_usable_ram_gb"] = ram["usable_ram_gb"]
    b["prior_host_usable_ram_gb"] = int(pve_p["host_usable_ram_gb_const"])
    b["host_cluster_vcpu"] = ram["cluster_vcpu_limit"]
    b["prior_host_cluster_vcpu"] = int(pve_p["host_cluster_vcpu_const"])
    b["max_vm_vcpu"] = ram["max_vm_vcpu"]
    b["host_reserved_ram_gb"] = ram["host_ram_gb"]
    b["ops00_ram_gb"] = ram["ops00_ram_gb"]
    b["pool_min_ram_gb"] = ram["pool_min_ram_gb"]
    b["pool_max_ram_gb"] = ram["pool_max_ram_gb"]
    b["guest_min_ram_gb"] = ram["guest_min_ram_gb"]
    b["guest_max_ram_gb"] = ram["guest_max_ram_gb"]
    b["total_min_ram_gb"] = ram["total_min_ram_gb"]
    b["total_max_ram_gb"] = ram["total_max_ram_gb"]
    b["total_disk_gib"] = int(disk["total_disk_gib"])
    b["thin_pool_gib"] = int(disk["thin_pool_gib"])
    b["thin_pool_max_pct"] = min(int(pve_p["thin_pool_max_pct"]), int(disk["thin_pool_max_pct"]))
    b["host_backup_disk_gib"] = int(cap["host_backup_disk_gib"])
    ir.assume(
        "vps_restore_drills_before_wipe",
        2,
        "M3 VPS cutover restore drills pending V-M3-07 execution (R-026)",
    )

    top_names = machines_by_tier(facts, {"prod_app", "net_gateway"})
    lower_names = [
        n for n, m in machines.items() if not m.get("external") and n not in set(top_names)
    ]
    b["prod_cpu_weight"] = min((int(machines[n].get("weight", 0)) for n in top_names), default=0)
    b["nonprod_cpu_weight"] = max(
        (int(machines[n].get("weight", 0)) for n in lower_names), default=0
    )
    net_gws = set(machines_by_tier(facts, "net_gateway"))
    stateful = machines_by_tier(facts, {"shared_data", "prod_app", "deploy_ctrl"})
    burst = machines_by_tier(facts, FOLLOW_MAIN_TIERS)
    b["net_gw_balloon"] = any(
        bool(machines[n].get("balloon"))
        or int(machines[n].get("min_ram_gb", machines[n].get("ram_gb", 0)))
        != int(machines[n].get("ram_gb", 0))
        for n in net_gws
    )
    b["net_gw_swap_gb"] = max((int(machines[n].get("swap_gib", 0)) for n in net_gws), default=0)
    b["data_ctrl_balloon"] = any(
        bool(machines[n].get("balloon"))
        or int(machines[n].get("min_ram_gb", machines[n].get("ram_gb", 0)))
        != int(machines[n].get("ram_gb", 0))
        for n in stateful
    )
    b["burst_balloon"] = (
        all(
            bool(machines[n].get("balloon"))
            and int(machines[n].get("min_ram_gb", machines[n].get("ram_gb", 0)))
            < int(machines[n].get("ram_gb", 0))
            for n in burst
        )
        if burst
        else False
    )
    b["burst_swap_gb"] = min((int(machines[n].get("swap_gib", 0)) for n in burst), default=0)
    ir.assume(
        "burst_container_dynamic_overcommit",
        False,
        "guest container cgroup dynamic overcommit pending runtime probe (R-026)",
    )

    vm_net = ipaddress.ip_network(facts["networks"]["vm_internal"]["cidr"])
    wg_net = ipaddress.ip_network(facts["networks"]["wireguard"]["cidr"])
    res_egress_raw = facts["networks"].get("reserved_egress_vm")
    res_egress = ipaddress.ip_address(str(res_egress_raw)) if res_egress_raw else None
    res_wg = {
        ipaddress.ip_address(str(v))
        for v in (facts["networks"]["wireguard"].get("reserved") or {}).values()
    }
    for req_tier in sorted(REQUIRED_KEEP_TIERS):
        if not machines_by_tier(facts, req_tier):
            record_ir_error(
                ir, "R-026", "V-M2-01", f"tier {req_tier!r} must declare at least one machine"
            )
    seen_vm: dict[Any, str] = {}
    seen_wg: dict[Any, str] = {}
    for name, m in machines.items():
        if m.get("tier") not in VALID_TIERS:
            record_ir_error(
                ir,
                "R-026",
                "V-M2-01",
                f"machine {name!r} must declare a valid tier (got {m.get('tier')!r})",
            )
        if "wg_ip" in m:
            wg_ip = ipaddress.ip_address(str(m["wg_ip"]))
            if wg_ip not in wg_net:
                record_ir_error(
                    ir, "R-026", "V-M2-01", f"machine {name!r} wg_ip {wg_ip} outside {wg_net}"
                )
            if wg_ip in res_wg:
                record_ir_error(
                    ir,
                    "R-026",
                    "V-M2-01",
                    f"machine {name!r} wg_ip {wg_ip} collides with reserved WireGuard IP",
                )
            if wg_ip in seen_wg:
                record_ir_error(
                    ir, "R-026", "V-M2-01", f"duplicate wg_ip {wg_ip}: {seen_wg[wg_ip]} and {name}"
                )
            seen_wg[wg_ip] = name
        if m.get("external"):
            continue
        m_ram = m.get("ram_gb")
        if not is_strict_int(m_ram) or m_ram < 1:
            record_ir_error(
                ir,
                "R-026",
                "V-M2-01",
                f"machine {name!r} ram_gb must be an integer >= 1 (got {m_ram!r})",
            )
        if "max_ram_gb" in m:
            record_ir_error(
                ir,
                "R-026",
                "V-M2-01",
                f"machine {name!r} must use ram_gb (not max_ram_gb) to match OpenTofu locals.tf",
            )
        if "min_ram_gb" in m:
            m_min = m.get("min_ram_gb")
            if not is_strict_int(m_min) or m_min < 1 or (is_strict_int(m_ram) and m_min > m_ram):
                record_ir_error(
                    ir,
                    "R-026",
                    "V-M2-01",
                    f"machine {name!r} min_ram_gb must be in [1, ram_gb] (got {m_min!r})",
                )
        vm_ip = ipaddress.ip_address(str(m["ip"]))
        if vm_ip in seen_vm:
            record_ir_error(
                ir, "R-026", "V-M2-01", f"duplicate ip {vm_ip}: {seen_vm[vm_ip]} and {name}"
            )
        if vm_ip not in vm_net:
            record_ir_error(ir, "R-026", "V-M2-01", f"machine {name!r} ip {vm_ip} outside {vm_net}")
        if res_egress and vm_ip == res_egress:
            record_ir_error(
                ir,
                "R-026",
                "V-M2-01",
                f"machine {name!r} ip {vm_ip} collides with reserved_egress_vm",
            )
        seen_vm[vm_ip] = name
