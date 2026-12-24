"""Fail-closed validation for capacity, flows, production pins, workflows, and parity."""

from __future__ import annotations

import argparse
import ipaddress
import json
import re
import subprocess
import sys
from pathlib import Path
from typing import Any

import yaml

from lib.hygiene import (
    TAILSCALE_CGNAT_NET,
    _iter_repo_files,
    cjk_file_stats,
    validate_public_hygiene,
)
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

_PINNED_USES_PATTERN = re.compile(r"^[^@\s]+@[0-9a-f]{40}\Z")
_COMMIT_SHA40_PATTERN = re.compile(r"^[0-9a-f]{40}\Z")
_TRAIN_TAG_PATTERN = re.compile(r"^train-\d+\.\d+\.\d+\Z")
_APP_VERSION_PATTERN = re.compile(r"^v\d+\.\d+\.\d+\Z")
_DIGEST_PATTERN = re.compile(r"^sha256:[0-9a-f]{64}\Z")
_PRODUCTION_KEYS = frozenset({"train", "iac", "apps"})
_REQUIRED_POS_CAP_KEYS = (
    "host_ram_gb",
    "ops00_ram_gb",
    "ops00_disk_gib",
    "total_ram_gb",
    "cluster_vcpu_limit",
    "thin_pool_gib",
    "host_backup_disk_gib",
)
MAX_SOURCE_FILE_LINES = 600
_SOURCE_LINE_CHECK_PREFIXES = ("lib/", "scripts/", "tests/")
_SOURCE_LINE_CHECK_SUFFIXES = (".py", ".sh")


def validate_capacity(facts: dict[str, Any]) -> list[str]:
    errors: list[str] = []
    cap = facts.get("capacity") or {}
    for key in _REQUIRED_POS_CAP_KEYS:
        val = cap.get(key)
        if not isinstance(val, int) or isinstance(val, bool) or val <= 0:
            errors.append(f"capacity.{key} must be an explicit positive integer (got {val!r})")
    ops_min = cap.get("ops00_min_ram_gb")
    if ops_min is not None and (
        not isinstance(ops_min, int) or isinstance(ops_min, bool) or ops_min < 0
    ):
        errors.append(f"capacity.ops00_min_ram_gb must be a non-negative integer (got {ops_min!r})")
    if errors:
        return errors

    machines = facts["machines"]
    ram = compute_ram_summary(facts)
    if ram["total_min_ram_gb"] * 3 > ram["usable_ram_gb"] * 2:
        floor_gb = ram["usable_ram_gb"] * 2 / 3
        errors.append(
            f"Guaranteed min RAM allocation {ram['total_min_ram_gb']} GB "
            + f"exceeds 2/3 host floor {floor_gb:.2f} GB (R-026)"
        )
    if ram["total_max_ram_gb"] * 3 > ram["usable_ram_gb"] * 4:
        ceil_gb = ram["usable_ram_gb"] * 4 / 3
        errors.append(
            f"Overcommit max RAM allocation {ram['total_max_ram_gb']} GB "
            + f"exceeds 4/3 host ceiling {ceil_gb:.2f} GB (R-026)"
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
            continue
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
    net_gateways = set(machines_by_tier(facts, "net_gateway"))

    vm_net = ipaddress.ip_network(facts["networks"]["vm_internal"]["cidr"])
    wg_net = ipaddress.ip_network(facts["networks"]["wireguard"]["cidr"])
    reserved_egress_raw = facts["networks"].get("reserved_egress_vm")
    reserved_egress_ip = (
        ipaddress.ip_address(str(reserved_egress_raw)) if reserved_egress_raw else None
    )
    reserved_wg_ips = {
        ipaddress.ip_address(str(v))
        for v in (facts["networks"]["wireguard"].get("reserved") or {}).values()
    }
    seen_vm_ips: dict[Any, str] = {}
    seen_wg_ips: dict[Any, str] = {}
    for name, m in machines.items():
        tier = m.get("tier")
        if tier not in VALID_TIERS:
            errors.append(f"machine {name!r} must declare a valid tier (got {tier!r})")
        if m.get("follow") == "main" and name not in allowed_follow:
            errors.append(
                f"machine {name!r} cannot set follow: main (must stay pinned by production.json)"
            )
        if name in prod_pinned and m.get("follow") is not None:
            errors.append(
                f"production machine {name!r} must not set 'follow' (pinned by production.json)"
            )
        if m.get("lan_ip") is not None and name not in net_gateways:
            errors.append(
                f"non-gateway machine {name!r} must not claim a home LAN address (R-005/R-011)"
            )
        if "wg_ip" in m:
            wg_ip = ipaddress.ip_address(str(m["wg_ip"]))
            if wg_ip not in wg_net:
                errors.append(f"machine {name!r} wg_ip {wg_ip} outside {wg_net}")
            if wg_ip in reserved_wg_ips:
                errors.append(f"machine {name!r} wg_ip {wg_ip} collides with reserved WireGuard IP")
            if wg_ip in seen_wg_ips:
                errors.append(f"duplicate wg_ip {wg_ip}: {seen_wg_ips[wg_ip]} and {name}")
            seen_wg_ips[wg_ip] = name
        if m.get("external"):
            continue
        vm_ip = ipaddress.ip_address(str(m["ip"]))
        if vm_ip in seen_vm_ips:
            errors.append(f"duplicate ip {vm_ip}: {seen_vm_ips[vm_ip]} and {name}")
        if vm_ip not in vm_net:
            errors.append(f"machine {name!r} ip {vm_ip} outside {vm_net}")
        if reserved_egress_ip and vm_ip == reserved_egress_ip:
            errors.append(f"machine {name!r} ip {vm_ip} collides with reserved_egress_vm")
        seen_vm_ips[vm_ip] = name
        expected_ipfilter = name not in net_gateways
        if m.get("ipfilter") is not expected_ipfilter:
            errors.append(
                f"machine {name!r} must set ipfilter: {str(expected_ipfilter).lower()}"
            )

    return errors


def validate_flows(facts: dict[str, Any]) -> list[str]:
    errors: list[str] = []
    machines = facts["machines"]
    lan_net = ipaddress.ip_network(facts["networks"]["lan"]["cidr"])
    reserved_lan = set(facts["networks"]["lan"]["reserved"].values())
    canary_allowlist = vps_canary_allowlist(facts)
    bao_host, bao_port = shared_endpoint(facts, "bao")
    s3_host, s3_port = prod_s3_endpoint(facts)
    net_gws = set(machines_by_tier(facts, "net_gateway"))
    bot_hosts = set(machines_by_tier(facts, "bot_sandbox"))
    nonprod_and_bot = set(machines_by_tier(facts, FOLLOW_MAIN_TIERS))
    prod_hosts = set(machines_by_tier(facts, "prod_app"))
    data_hosts = set(machines_by_tier(facts, "shared_data"))
    vps_hosts = set(machines_by_tier(facts, "external_vps"))

    for idx, flow in enumerate(facts.get("flows", ())):
        src = flow.get("from")
        dst = flow.get("to")
        ports = flow.get("ports")
        deny_ports = flow.get("deny_ports", ())
        enabled = flow.get("enabled", True)
        phase = flow.get("phase")

        if not isinstance(ports, list) or not ports or not all(
            isinstance(p, int) and not isinstance(p, bool) and 1 <= p <= 65535 for p in ports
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
            errors.append(
                f"flow[{idx}]: SSH to gateway {dst!r}:22 exposes $HOME_LAN_CIDR (R-011)"
            )

        if src in bot_hosts and enabled and dst == bao_host and bao_port in ports:
            errors.append(
                f"flow[{idx}]: {src} must not reach {bao_host}:{bao_port} OpenBao (R-011 isolation)"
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
            allowed_ports = canary_allowlist.get(dst)
            if phase != "m3_8_canary":
                errors.append(f"flow[{idx}]: pre-wipe {src} cannot have enabled flow to {dst!r}")
            elif allowed_ports is None or not set(ports).issubset(allowed_ports):
                errors.append(
                    f"flow[{idx}]: {src} canary flow to {dst!r}:{ports} exceeds allowlist"
                )

        if (src in nonprod_and_bot or src == "all_vms") and enabled:
            if dst in prod_hosts:
                errors.append(f"flow[{idx}]: {src} must not reach {dst} (Q9 isolation)")
            if dst == s3_host and s3_port in ports:
                errors.append(
                    f"flow[{idx}]: {src} must not reach {s3_host}:{s3_port} prod S3 (Q9 isolation)"
                )

        if src == "all_vms" and dst == "internet":
            if not isinstance(deny_ports, list) or 25 not in deny_ports:
                errors.append(f"flow[{idx}]: outbound internet flow must deny port 25")

    return errors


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
    path: Path = PRODUCTION_PATH,
    *,
    repo_root: Path | None = None,
) -> list[str]:
    if not path.is_file():
        return [f"missing {path}"]
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        return [f"invalid JSON in {path}: {exc}"]
    if not isinstance(data, dict):
        return ["production.json must be a JSON object"]
    errors: list[str] = []
    if "hosts" in data:
        errors.append(
            "production.json legacy 'hosts' key is retired; use single 'iac' field (R-018)"
        )
    extra_keys = sorted(set(data) - _PRODUCTION_KEYS - {"hosts"})
    if extra_keys:
        errors.append(f"production.json contains unexpected keys: {extra_keys}")
    for key in ("train", "iac", "apps"):
        if key not in data:
            errors.append(f"production.json missing required key {key!r}")
    train = data.get("train")
    if "train" in data and (not isinstance(train, str) or not _TRAIN_TAG_PATTERN.match(train)):
        errors.append(f"production.json 'train' must match train-X.Y.Z (got {train!r})")
    val = data.get("iac")
    if "iac" in data:
        if not isinstance(val, str) or not _COMMIT_SHA40_PATTERN.match(val):
            errors.append(
                f"production.json 'iac' must be a 40-char hex commit SHA (got {val!r})"
            )
        else:
            git_root = (
                repo_root
                if repo_root is not None
                else (REPO_ROOT if path == PRODUCTION_PATH else None)
            )
            if git_root is not None and (git_root / ".git").exists():
                proc = subprocess.run(
                    ["git", "-C", str(git_root), "cat-file", "-t", val],
                    capture_output=True,
                    text=True,
                )
                if proc.returncode != 0 or proc.stdout.strip() != "commit":
                    errors.append(f"production.json 'iac' commit {val} not found in git history")
                else:
                    target_ref = _ancestry_target_ref(git_root)
                    anc = subprocess.run(
                        [
                            "git",
                            "-C",
                            str(git_root),
                            "merge-base",
                            "--is-ancestor",
                            val,
                            target_ref,
                        ],
                        capture_output=True,
                        text=True,
                    )
                    if anc.returncode != 0:
                        errors.append(
                            f"production.json 'iac' commit {val} is not an ancestor of {target_ref}"
                        )
    apps = data.get("apps")
    if "apps" in data:
        if not isinstance(apps, dict):
            errors.append("production.json 'apps' must be a JSON object")
        else:
            for app_name, spec in apps.items():
                if not isinstance(spec, dict):
                    errors.append(f"production.json apps.{app_name} must be a JSON object")
                    continue
                ver = spec.get("version")
                if not isinstance(ver, str) or not _APP_VERSION_PATTERN.match(ver):
                    errors.append(f"production.json apps.{app_name}.version must match vX.Y.Z")
                images = spec.get("images")
                if not isinstance(images, dict) or not images:
                    errors.append(
                        f"production.json apps.{app_name}.images must be a non-empty object"
                    )
                    continue
                for comp, digest in images.items():
                    if not isinstance(digest, str) or not _DIGEST_PATTERN.match(digest):
                        errors.append(
                            f"production.json apps.{app_name}.images.{comp} "
                            + "must be a sha256:<64-hex> digest"
                        )
    return errors


def validate_names_parity(facts: dict[str, Any], names_path: Path = NAMES_PATH) -> list[str]:
    if not names_path.is_file():
        return [f"missing {names_path}; run python3 -m lib.names --generate"]
    expected = json.dumps(build_names_table(facts), indent=2, sort_keys=False) + "\n"
    actual = names_path.read_text(encoding="utf-8")
    if actual != expected:
        return [f"{names_path} differs from generated output of facts.yaml"]
    return []


def validate_skill_mirrors(root: Path = REPO_ROOT) -> list[str]:
    errors: list[str] = []
    agents_dir = root / ".agents" / "skills"
    claude_dir = root / ".claude" / "skills"
    if not agents_dir.is_dir():
        return errors

    agent_skills = sorted(p for p in agents_dir.iterdir() if p.is_dir())
    for sdir in agent_skills:
        src = sdir / "SKILL.md"
        dst = claude_dir / sdir.name / "SKILL.md"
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
        agent_names = {p.name for p in agent_skills}
        for cdir in sorted(p for p in claude_dir.iterdir() if p.is_dir()):
            if cdir.name not in agent_names:
                errors.append(f"orphan skill mirror: {cdir.relative_to(root)}")
    return errors


def _validate_local_action(root: Path, ref: str, owner_label: str, seen: set[Path]) -> list[str]:
    errors: list[str] = []
    target_dir = (root / ref).resolve()
    try:
        target_dir.relative_to(root.resolve())
    except ValueError:
        return [f"local action escapes repository root: {ref!r} at {owner_label}"]
    action_file = next(
        (
            target_dir / name
            for name in ("action.yml", "action.yaml")
            if (target_dir / name).is_file()
        ),
        None,
    )
    if action_file is None:
        return [f"missing local action manifest for {ref!r} at {owner_label}"]
    if action_file in seen:
        return []
    seen.add(action_file)
    data = yaml.safe_load(action_file.read_text(encoding="utf-8"))
    runs = data.get("runs") if isinstance(data, dict) else None
    steps = runs.get("steps") if isinstance(runs, dict) else None
    rel = action_file.relative_to(root).as_posix()
    for step in steps or ():
        if not isinstance(step, dict):
            continue
        sref = step.get("uses")
        if not isinstance(sref, str):
            continue
        if sref.startswith("./"):
            errors.extend(_validate_local_action(root, sref, rel, seen))
        elif not _PINNED_USES_PATTERN.match(sref):
            errors.append(f"unpinned composite action step {sref!r} at {rel}")
    return errors


def validate_workflows(root: Path = REPO_ROOT) -> list[str]:
    errors: list[str] = []
    seen_actions: set[Path] = set()
    wf_dir = root / ".github" / "workflows"
    if wf_dir.is_dir():
        for wf in sorted(
            p for p in wf_dir.iterdir() if p.suffix in {".yml", ".yaml"} and p.is_file()
        ):
            rel = wf.relative_to(root).as_posix()
            data = yaml.safe_load(wf.read_text(encoding="utf-8"))
            if not isinstance(data, dict):
                continue
            jobs = data.get("jobs")
            if not isinstance(jobs, dict):
                continue
            for job_id, job in jobs.items():
                if not isinstance(job, dict):
                    continue
                job_uses = job.get("uses")
                if isinstance(job_uses, str):
                    if job_uses.startswith("./"):
                        errors.extend(
                            _validate_local_action(root, job_uses, f"{rel}:{job_id}", seen_actions)
                        )
                    elif not _PINNED_USES_PATTERN.match(job_uses):
                        errors.append(
                            f"unpinned workflow action {job_uses!r} at {rel} job {job_id}"
                        )
                for step in job.get("steps") or ():
                    if not isinstance(step, dict):
                        continue
                    ref = step.get("uses")
                    if not isinstance(ref, str):
                        continue
                    if ref.startswith("./"):
                        errors.extend(
                            _validate_local_action(root, ref, f"{rel}:{job_id}", seen_actions)
                        )
                    elif not _PINNED_USES_PATTERN.match(ref):
                        errors.append(f"unpinned workflow action {ref!r} at {rel} job {job_id}")
    actions_dir = root / ".github" / "actions"
    if actions_dir.is_dir():
        for af in sorted(actions_dir.rglob("*")):
            if not af.is_file() or af.name not in {"action.yml", "action.yaml"}:
                continue
            if af in seen_actions:
                continue
            rel_dir = "./" + af.parent.relative_to(root).as_posix()
            errors.extend(_validate_local_action(root, rel_dir, rel_dir, seen_actions))
    return errors


def validate_source_line_limits(
    root: Path = REPO_ROOT,
    *,
    max_lines: int = MAX_SOURCE_FILE_LINES,
) -> list[str]:
    errors: list[str] = []
    for path in _iter_repo_files(root):
        rel = path.relative_to(root).as_posix()
        if not rel.startswith(_SOURCE_LINE_CHECK_PREFIXES):
            continue
        if not rel.endswith(_SOURCE_LINE_CHECK_SUFFIXES):
            continue
        if not path.is_file():
            continue
        try:
            line_count = len(path.read_text(encoding="utf-8").splitlines())
        except UnicodeDecodeError:
            continue
        if line_count > max_lines:
            errors.append(
                f"source file {rel} has {line_count} lines "
                + f"(must not exceed {max_lines}-line limit)"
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
    errors: list[str] = []
    errors += validate_capacity(facts)
    errors += validate_flows(facts)
    errors += validate_production_json(production_path)
    errors += validate_names_parity(facts, names_path)
    errors += validate_skill_mirrors(root)
    errors += validate_workflows(root)
    errors += validate_source_line_limits(root)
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
        facts_path=args.facts,
        names_path=args.names,
        production_path=args.production,
        check_hygiene=not args.no_hygiene,
    )
    if errors:
        for err in errors:
            print(f"ERROR: {err}", file=sys.stderr)
        return 1
    print("validate OK: capacity, flows, production.json, names parity, skills, and hygiene pass")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
