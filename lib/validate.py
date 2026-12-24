"""Fail-closed SSOT validation using Pydantic, zizmor, and shared flow graph helpers."""

from __future__ import annotations

import argparse
import ipaddress
import json
import re
import shutil
import subprocess
import sys
from collections import deque
from pathlib import Path
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator, model_validator

from lib.hygiene import TAILSCALE_CGNAT_NET, cjk_file_stats, validate_public_hygiene
from lib.names import build_names_table
from lib.ssot import (
    FACTS_PATH,
    FOLLOW_MAIN_TIERS,
    NAMES_PATH,
    OUT_OF_POOL_HOSTS,
    PRODUCTION_PATH,
    PRODUCTION_PINNED_TIERS,
    REPO_ROOT,
    REQUIRED_KEEP_TIERS,
    RETIRED_RUNNER_RE,
    VALID_TIERS,
    all_deploy_ctrl_endpoints,
    compute_disk_summary,
    compute_ram_summary,
    load_facts,
    machines_by_tier,
    prod_s3_endpoint,
    shared_endpoint,
    vps_canary_allowlist,
)

__all__ = [
    "TAILSCALE_CGNAT_NET",
    "cjk_file_stats",
    "flow_edges",
    "multihop_can_reach",
    "validate_all",
    "validate_capacity",
    "validate_flows",
    "validate_names_parity",
    "validate_production_json",
    "validate_public_hygiene",
    "validate_skill_mirrors",
    "validate_source_line_limits",
    "validate_workflows",
]

MAX_SOURCE_FILE_LINES = 600
_SOURCE_LINE_CHECK_PREFIXES = ("lib/", "scripts/", "tests/")
_SOURCE_LINE_CHECK_SUFFIXES = (".py", ".sh")
_REQUIRED_POS_CAP_KEYS = (
    "host_ram_gb", "ops00_ram_gb", "ops00_disk_gib", "total_ram_gb",
    "cluster_vcpu_limit", "thin_pool_gib", "host_backup_disk_gib",
)


def _is_int(val: Any) -> bool:
    return isinstance(val, int) and not isinstance(val, bool)


def validate_capacity(facts: dict[str, Any]) -> list[str]:
    errors: list[str] = []
    cap = facts.get("capacity") or {}
    for key in _REQUIRED_POS_CAP_KEYS:
        val = cap.get(key)
        if not _is_int(val) or val <= 0:
            errors.append(f"capacity.{key} must be an explicit positive integer (got {val!r})")
    ops_min = cap.get("ops00_min_ram_gb")
    if ops_min is not None and (not _is_int(ops_min) or ops_min < 0):
        errors.append(f"capacity.ops00_min_ram_gb must be a non-negative integer (got {ops_min!r})")
    if errors:
        return errors

    machines = facts["machines"]
    ram = compute_ram_summary(facts)
    if ram["total_min_ram_gb"] * 3 > ram["usable_ram_gb"] * 2:
        errors.append(
            f"Guaranteed min RAM allocation {ram['total_min_ram_gb']} GB "
            + f"exceeds 2/3 host floor {ram['usable_ram_gb'] * 2 / 3:.2f} GB (R-026)"
        )
    if ram["total_max_ram_gb"] * 3 > ram["usable_ram_gb"] * 4:
        errors.append(
            f"Overcommit max RAM allocation {ram['total_max_ram_gb']} GB "
            + f"exceeds 4/3 host ceiling {ram['usable_ram_gb'] * 4 / 3:.2f} GB (R-026)"
        )
    if ram["max_vm_vcpu"] > ram["cluster_vcpu_limit"]:
        errors.append(
            f"VM vCPU allocation {ram['max_vm_vcpu']} "
            + f"exceeds single-cluster width {ram['cluster_vcpu_limit']} (R-026)"
        )
    disk = compute_disk_summary(facts)
    if disk["total_disk_gib"] > disk["max_disk_gib"]:
        errors.append(
            f"Disk allocation {disk['total_disk_gib']} GiB exceeds "
            + f"{disk['thin_pool_max_pct']}% thin-pool limit ({disk['max_disk_gib']:.2f} GiB)"
        )
    for req_tier in sorted(REQUIRED_KEEP_TIERS):
        tier_hosts = sorted(machines_by_tier(facts, req_tier))
        if not tier_hosts:
            errors.append(f"tier {req_tier!r} must declare at least one machine")
        for name in tier_hosts:
            if not machines[name].get("keep"):
                errors.append(f"machine {name!r} must exist and set keep: true")
    for name in sorted(machines_by_tier(facts, "bot_sandbox")):
        if machines[name].get("keep") is not False:
            errors.append(f"machine {name!r} must set keep: false (v2.1 disposable bot_os)")
    for name in sorted(machines):
        if name in OUT_OF_POOL_HOSTS:
            errors.append(
                f"out-of-pool rescue/operator host {name!r} must not be in managed machines (R-005)"
            )
        if RETIRED_RUNNER_RE.match(name):
            errors.append(f"machine {name!r} matches retired CI runner pattern (R-007)")

    allowed_follow = set(machines_by_tier(facts, FOLLOW_MAIN_TIERS))
    prod_pinned = set(machines_by_tier(facts, PRODUCTION_PINNED_TIERS))
    net_gws = set(machines_by_tier(facts, "net_gateway"))
    lan_reserved = (facts.get("networks", {}).get("lan", {}) or {}).get("reserved") or {}
    non_gw_lan_ips = {str(v) for k, v in lan_reserved.items() if k not in net_gws}
    vm_net = ipaddress.ip_network(facts["networks"]["vm_internal"]["cidr"])
    wg_net = ipaddress.ip_network(facts["networks"]["wireguard"]["cidr"])
    res_egress_raw = facts["networks"].get("reserved_egress_vm")
    res_egress = ipaddress.ip_address(str(res_egress_raw)) if res_egress_raw else None
    res_wg = {
        ipaddress.ip_address(str(v))
        for v in (facts["networks"]["wireguard"].get("reserved") or {}).values()
    }
    seen_vm: dict[Any, str] = {}
    seen_wg: dict[Any, str] = {}
    for name, m in machines.items():
        if m.get("tier") not in VALID_TIERS:
            errors.append(f"machine {name!r} must declare a valid tier (got {m.get('tier')!r})")
        if m.get("follow") == "main" and name not in allowed_follow:
            errors.append(
                f"machine {name!r} cannot set follow: main (must stay pinned by production.json)"
            )
        if name in prod_pinned and m.get("follow") is not None:
            errors.append(f"production machine {name!r} must not set 'follow'")
        if m.get("lan_ip") is not None and name not in net_gws:
            errors.append(
                f"non-gateway machine {name!r} must not claim a home LAN address (R-005/R-011)"
            )
        if name in net_gws:
            gw_lan = str(m.get("lan_ip") or "")
            exp_lan = str(lan_reserved.get(name) or "")
            if not gw_lan or gw_lan != exp_lan:
                errors.append(f"gateway {name!r} lan_ip {gw_lan!r} != reserved {exp_lan!r}")
        if "wg_ip" in m:
            wg_ip = ipaddress.ip_address(str(m["wg_ip"]))
            if wg_ip not in wg_net:
                errors.append(f"machine {name!r} wg_ip {wg_ip} outside {wg_net}")
            if wg_ip in res_wg:
                errors.append(f"machine {name!r} wg_ip {wg_ip} collides with reserved WireGuard IP")
            if wg_ip in seen_wg:
                errors.append(f"duplicate wg_ip {wg_ip}: {seen_wg[wg_ip]} and {name}")
            seen_wg[wg_ip] = name
        if m.get("external"):
            continue
        vm_ip = ipaddress.ip_address(str(m["ip"]))
        if vm_ip in seen_vm:
            errors.append(f"duplicate ip {vm_ip}: {seen_vm[vm_ip]} and {name}")
        if vm_ip not in vm_net:
            errors.append(f"machine {name!r} ip {vm_ip} outside {vm_net}")
        if res_egress and vm_ip == res_egress:
            errors.append(f"machine {name!r} ip {vm_ip} collides with reserved_egress_vm")
        if m.get("lan_ip") is not None and str(m["lan_ip"]) in non_gw_lan_ips:
            errors.append(f"managed VM {name!r} claims reserved host IP {m['lan_ip']}")
        seen_vm[vm_ip] = name
        exp_ipf = name not in net_gws
        if m.get("ipfilter") is not exp_ipf:
            errors.append(f"machine {name!r} must set ipfilter: {str(exp_ipf).lower()}")
    return errors


def flow_edges(facts: dict[str, Any]) -> list[tuple[str, str, set[int]]]:
    """Expand enabled flows (including 'all_vms') into (src, dst, port_set) edges."""
    pool = [
        name for name, spec in (facts.get("machines") or {}).items()
        if isinstance(spec, dict) and not spec.get("external")
    ]
    edges: list[tuple[str, str, set[int]]] = []
    for flow in facts.get("flows") or ():
        if not flow.get("enabled", True):
            continue
        raw_src, dst = str(flow.get("from", "")), str(flow.get("to", ""))
        ports = {int(p) for p in (flow.get("ports") or ()) if _is_int(p)}
        for src in (pool if raw_src == "all_vms" else [raw_src]):
            edges.append((src, dst, ports))
    return edges


def multihop_can_reach(
    facts: dict[str, Any], src: str, target_dst: str, target_port: int | None = None
) -> list[str] | None:
    """Return shortest path if src reaches target_dst(:port) directly or via SSH (22) pivots."""
    adj: dict[str, list[tuple[str, set[int]]]] = {}
    for u, v, ports in flow_edges(facts):
        if v != "internet" and u != v:
            adj.setdefault(u, []).append((v, ports))
    q: deque[list[str]] = deque([[src]])
    visited = {src}
    while q:
        path = q.popleft()
        for nxt, ports in adj.get(path[-1], ()):
            if nxt == target_dst and (target_port is None or target_port in ports):
                return [*path, nxt]
            if 22 in ports:
                if nxt == target_dst:
                    return [*path, nxt]
                if nxt not in visited:
                    visited.add(nxt)
                    q.append([*path, nxt])
    return None


def validate_flows(facts: dict[str, Any]) -> list[str]:
    errors: list[str] = []
    machines = facts["machines"]
    non_ext = [n for n, m in machines.items() if isinstance(m, dict) and not m.get("external")]
    lan_net = ipaddress.ip_network(facts["networks"]["lan"]["cidr"])
    reserved_lan = set(facts["networks"]["lan"]["reserved"].values())
    canary_allowlist = vps_canary_allowlist(facts)
    bao_host, bao_port = shared_endpoint(facts, "bao")
    s3_host, s3_port = prod_s3_endpoint(facts)
    ctrl_eps = all_deploy_ctrl_endpoints(facts)
    net_gws = set(machines_by_tier(facts, "net_gateway"))
    bot_hosts = set(machines_by_tier(facts, "bot_sandbox"))
    nonprod_and_bot = set(machines_by_tier(facts, FOLLOW_MAIN_TIERS))
    prod_hosts = set(machines_by_tier(facts, "prod_app"))
    data_hosts = set(machines_by_tier(facts, "shared_data"))
    vps_hosts = set(machines_by_tier(facts, "external_vps"))
    allowed_data_ports: dict[str, set[int]] = {}
    for key in ("otlp", "analytics"):
        if key in (facts.get("shared") or {}):
            h, p = shared_endpoint(facts, key)
            allowed_data_ports.setdefault(h, set()).add(p)

    for idx, flow in enumerate(facts.get("flows", ())):
        src, dst = flow.get("from"), flow.get("to")
        ports, deny_ports = flow.get("ports"), flow.get("deny_ports", ())
        enabled, phase = flow.get("enabled", True), flow.get("phase")
        if not isinstance(ports, list) or not ports or not all(
            _is_int(p) and 1 <= p <= 65535 for p in ports
        ):
            errors.append(f"flow[{idx}]: ports must be a non-empty list of valid integer ports")
            continue
        if src not in machines and src != "all_vms":
            errors.append(f"flow[{idx}]: unknown source {src!r}")
        if dst not in machines and dst != "internet":
            errors.append(f"flow[{idx}]: unknown destination {dst!r}")
        if enabled and dst in reserved_lan:
            errors.append(f"flow[{idx}]: forbidden flow targeting LAN/management {dst!r}")
        elif enabled and isinstance(dst, str) and dst not in machines and dst != "internet":
            try:
                if ipaddress.ip_network(dst, strict=False).overlaps(lan_net):
                    errors.append(f"flow[{idx}]: forbidden flow overlapping LAN {dst!r}")
            except ValueError:
                pass
        if enabled and 25 in ports:
            errors.append(f"flow[{idx}]: SMTP TCP 25 is forbidden on enabled flows (R-010)")
        if enabled and dst in net_gws and 22 in ports:
            errors.append(f"flow[{idx}]: SSH to gateway {dst!r}:22 exposes $HOME_LAN_CIDR (R-011)")
        if src in bot_hosts and enabled and dst == bao_host and bao_port in ports:
            errors.append(
                f"flow[{idx}]: {src} must not reach {bao_host}:{bao_port} OpenBao (R-011)"
            )
        if enabled and src in (prod_hosts | data_hosts) and dst in nonprod_and_bot:
            errors.append(
                f"flow[{idx}]: reverse flow {src}->{dst} violates one-way egress (R-011)"
            )
        if enabled and dst in bot_hosts and src != dst:
            errors.append(
                f"flow[{idx}]: inbound flow {src}->{dst} into bot_sandbox is forbidden (R-011)"
            )
        if src in vps_hosts and enabled:
            allow = canary_allowlist.get(dst)
            if phase != "m3_8_canary":
                errors.append(f"flow[{idx}]: pre-wipe {src} cannot have enabled flow to {dst!r}")
            elif allow is None or not set(ports).issubset(allow):
                errors.append(
                    f"flow[{idx}]: {src} canary flow to {dst!r}:{ports} exceeds allowlist"
                )
        if (src in nonprod_and_bot or src == "all_vms") and enabled:
            if dst in prod_hosts:
                errors.append(f"flow[{idx}]: {src} must not reach {dst} (Q9 isolation)")
            if dst == s3_host and s3_port in ports:
                errors.append(f"flow[{idx}]: {src} must not reach {s3_host}:{s3_port} prod S3 (Q9)")
        if src == "all_vms" and dst == "internet":
            if not isinstance(deny_ports, list) or 25 not in deny_ports:
                errors.append(f"flow[{idx}]: outbound internet flow must deny port 25")

    edges = flow_edges(facts)
    for src in non_ext:
        for gw in sorted(net_gws):
            if src != gw and (p := multihop_can_reach(facts, src, gw, 22)):
                errors.append(f"{src}->gateway:{gw}:22 via {p}")
    for src in sorted(nonprod_and_bot):
        for ph in sorted(prod_hosts):
            if p := multihop_can_reach(facts, src, ph):
                errors.append(f"{src}->{ph} via {p}")
        if p := multihop_can_reach(facts, src, s3_host, s3_port):
            errors.append(f"{src}->{s3_host}:{s3_port} via {p}")
        pivots = {src} | {
            mid for mid in non_ext if mid != src and multihop_can_reach(facts, src, mid, 22)
        }
        for u, v, ports in edges:
            if u in pivots and v in allowed_data_ports:
                if extra := sorted(ports - allowed_data_ports[v]):
                    errors.append(f"{src}(via {u})->{v} non-telemetry ports {extra}")
    for src in sorted(bot_hosts):
        for h, port in [(bao_host, bao_port), *ctrl_eps]:
            if p := multihop_can_reach(facts, src, h, port):
                errors.append(f"{src}->{h}:{port} via {p}")
    return errors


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
            capture_output=True, text=True,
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
            capture_output=True, text=True,
        )
        if cat.returncode != 0 or cat.stdout.strip() != "commit":
            return [f"production.json 'iac' commit {pin.iac} not found in git history"]
        target = _ancestry_target_ref(git_root)
        anc = subprocess.run(
            ["git", "-C", str(git_root), "merge-base", "--is-ancestor", pin.iac, target],
            capture_output=True, text=True,
        )
        if anc.returncode != 0:
            return [f"production.json 'iac' commit {pin.iac} is not an ancestor of {target}"]
    return []


def validate_names_parity(facts: dict[str, Any], names_path: Path = NAMES_PATH) -> list[str]:
    if not names_path.is_file():
        return [f"missing {names_path}; run python3 -m lib.names --generate"]
    expected = json.dumps(build_names_table(facts), indent=2, sort_keys=False) + "\n"
    if names_path.read_text(encoding="utf-8") != expected:
        return [f"{names_path} differs from generated output of facts.yaml"]
    return []


def validate_skill_mirrors(root: Path = REPO_ROOT) -> list[str]:
    errors: list[str] = []
    agents_dir, claude_dir = root / ".agents" / "skills", root / ".claude" / "skills"
    if not agents_dir.is_dir():
        return errors
    skills = sorted(p for p in agents_dir.iterdir() if p.is_dir())
    for sdir in skills:
        src, dst = sdir / "SKILL.md", claude_dir / sdir.name / "SKILL.md"
        if src.is_symlink():
            errors.append(f"{src.relative_to(root)} must be a physical file, not a symlink")
        if not src.is_file():
            errors.append(f"missing {src.relative_to(root)}")
            continue
        if dst.is_symlink():
            errors.append(f"{dst.relative_to(root)} must be a physical file, not a symlink")
        elif not dst.is_file():
            errors.append(f"missing mirrored skill {dst.relative_to(root)}")
        elif dst.read_bytes() != src.read_bytes():
            errors.append(f"skill mirror drift: {dst.relative_to(root)} != {src.relative_to(root)}")
    if claude_dir.is_dir():
        names = {p.name for p in skills}
        for cdir in sorted(p for p in claude_dir.iterdir() if p.is_dir()):
            if cdir.name not in names:
                errors.append(f"orphan skill mirror: {cdir.relative_to(root)}")
    return errors


def _zizmor_bin() -> str | None:
    cand = Path(sys.executable).parent / "zizmor"
    return str(cand) if cand.is_file() else shutil.which("zizmor")


def validate_workflows(root: Path = REPO_ROOT) -> list[str]:
    """Audit .github/workflows and .github/actions via zizmor + local-action existence check."""
    errors: list[str] = []
    gh_dir = root / ".github"
    if not gh_dir.is_dir():
        return errors
    resolved_root = root.resolve()
    for path in sorted(gh_dir.rglob("*")):
        if not path.is_file() or path.suffix not in {".yml", ".yaml"}:
            continue
        for m in re.finditer(r"uses:\s*['\"]?(\./[^\s'\",}]+)", path.read_text(encoding="utf-8")):
            ref = m.group(1)
            target = (root / ref).resolve()
            try:
                target.relative_to(resolved_root)
            except ValueError:
                errors.append(f"local action escapes repository root: {ref!r} at {path.name}")
                continue
            if not any((target / f).is_file() for f in ("action.yml", "action.yaml")):
                errors.append(f"missing local action manifest for {ref!r} at {path.name}")
    zbin = _zizmor_bin()
    if zbin is None:
        return [*errors, "zizmor binary not found; install dev dependencies"]
    proc = subprocess.run(
        [zbin, "--offline", "--no-progress", "--format", "json", str(gh_dir)],
        capture_output=True, text=True,
    )
    try:
        findings = json.loads(proc.stdout) if proc.stdout.strip() else []
    except json.JSONDecodeError:
        return [*errors, f"zizmor output unparseable (rc={proc.returncode}): {proc.stderr.strip()}"]
    for item in findings:
        ident = item.get("ident", "")
        sev = (item.get("determinations") or {}).get("severity", "")
        if ident == "unpinned-uses" or sev == "High":
            locs = item.get("locations") or [{}]
            vpath = (((locs[0].get("symbolic") or {}).get("key") or {}).get("Local") or {}).get(
                "verbatim_path", ""
            )
            errors.append(f"zizmor {ident} ({sev}) at {vpath}: {item.get('desc', '')}")
    return errors


def validate_source_line_limits(
    root: Path = REPO_ROOT, *, max_lines: int = MAX_SOURCE_FILE_LINES
) -> list[str]:
    from lib.hygiene import _iter_repo_files

    errors: list[str] = []
    for path in _iter_repo_files(root):
        rel = path.relative_to(root).as_posix()
        if not rel.startswith(_SOURCE_LINE_CHECK_PREFIXES) or not rel.endswith(
            _SOURCE_LINE_CHECK_SUFFIXES
        ):
            continue
        if not path.is_file():
            continue
        try:
            count = len(path.read_text(encoding="utf-8").splitlines())
        except UnicodeDecodeError:
            continue
        if count > max_lines:
            errors.append(
                f"source file {rel} has {count} lines (must not exceed {max_lines}-line limit)"
            )
    return errors


def validate_all(
    *,
    root: Path = REPO_ROOT,
    facts_path: Path = FACTS_PATH,
    names_path: Path = NAMES_PATH,
    production_path: Path = PRODUCTION_PATH,
    check_hygiene: bool = True,
) -> list[str]:
    facts = load_facts(facts_path)
    errors = (
        validate_capacity(facts)
        + validate_flows(facts)
        + validate_production_json(production_path)
        + validate_names_parity(facts, names_path)
        + validate_skill_mirrors(root)
        + validate_workflows(root)
        + validate_source_line_limits(root)
    )
    if check_hygiene:
        errors += validate_public_hygiene(root, facts=facts)
    return errors


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--facts", type=Path, default=FACTS_PATH)
    parser.add_argument("--names", type=Path, default=NAMES_PATH)
    parser.add_argument("--production", type=Path, default=PRODUCTION_PATH)
    parser.add_argument("--no-hygiene", action="store_true")
    args = parser.parse_args(argv)
    errors = validate_all(
        facts_path=args.facts, names_path=args.names,
        production_path=args.production, check_hygiene=not args.no_hygiene,
    )
    if errors:
        for err in errors:
            print(f"ERROR: {err}", file=sys.stderr)
        return 1
    print("validate OK: capacity, flows, production.json, names parity, skills, and hygiene pass")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
