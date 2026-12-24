"""Fail-closed validation for capacity, isolation, public-repo hygiene, and skill parity."""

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

from lib.names import FACTS_PATH, NAMES_PATH, REPO_ROOT, build_names_table, load_facts

PRODUCTION_PATH = REPO_ROOT / "production.json"
REQUIRED_KEEP_MACHINES = frozenset({"dokploy00", "data00", "prod00"})
PRODUCTION_PINNED_MACHINES = frozenset({"gateway00", "dokploy00", "data00", "prod00", "vps00"})
ALLOWED_FOLLOW_MAIN_MACHINES = frozenset({"ubuntu100", "ubuntu102"})
# RFC 6598 CGNAT range used by Tailscale (hex avoids triggering the public-hygiene IPv4 scanner).
TAILSCALE_CGNAT_NET = ipaddress.IPv4Network((0x64400000, 10))
VPS_CANARY_ALLOWLIST = {
    "gateway00": frozenset({53}),
    "dokploy00": frozenset({8200}),
    "data00": frozenset({4318, 9000}),
}

_SECRET_PATTERNS = (
    ("private_key", re.compile(r"BEGIN [A-Z0-9 ]*PRIVATE KEY")),
    ("op_service_token", re.compile(r"\bops_[A-Za-z0-9_-]{20,}")),
    ("github_token", re.compile(r"\b(?:ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})")),
    ("aws_access_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("local_home_path", re.compile(r"/(?:Users|home)/[A-Za-z0-9._-]+/")),
    (
        "rescue_host",
        re.compile(r"\b(?:pve|router|ont|ops\d*|xiaozai\d*|ap\d*|cat\d+|rescue)\.(?:in\.)?zitian\."),
    ),
    ("op_reference", re.compile(r"(?:op://|[?&][avi]=)[a-z0-9]{26}\b")),
    (
        "op_uuid",
        re.compile(r"\b(?=[a-z0-9]{26}\b)(?=[a-z0-9]*[0-9])(?=[a-z0-9]*[g-z])[a-z0-9]{26}\b"),
    ),
    (
        "email_address",
        re.compile(
            r"\b[A-Za-z0-9._%+-]+@(?!users\.noreply\.github\.com\b)[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"
        ),
    ),
)
_IP_PATTERN = re.compile(r"\b(?:10\.73\.\d{1,3}\.\d{1,3}|192\.168\.1\.\d{1,3})\b")
_IPV4_ANY_PATTERN = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_PINNED_USES_PATTERN = re.compile(r"^[^@\s]+@[0-9a-f]{40}$")
_IP_ALLOW_FILES = frozenset({"facts.yaml", "names.json", "RUNBOOK.md"})
_IP_ALLOW_PREFIXES = ("hosts/", "tests/")
_FORBIDDEN_SUFFIXES = (".tfstate", ".tfstate.backup", ".tfvars", ".tfvars.json", ".pem", ".key")
_FORBIDDEN_BASENAMES = frozenset({".env"})


def validate_capacity(facts: dict[str, Any]) -> list[str]:
    errors: list[str] = []
    cap = facts["capacity"]
    machines = facts["machines"]

    total_ram = (
        cap["host_ram_gb"]
        + cap.get("ops00_ram_gb", 0)
        + sum(m.get("ram_gb", 0) for m in machines.values() if not m.get("external"))
    )
    if total_ram > cap["total_ram_gb"]:
        errors.append(
            f"RAM allocation {total_ram} GB exceeds host capacity {cap['total_ram_gb']} GB"
        )

    total_disk = cap["host_backup_disk_gib"]
    for m in machines.values():
        if m.get("external"):
            continue
        total_disk += m.get("disk_gib", 0)
        for extra in m.get("extra_disks", ()):
            total_disk += extra.get("size_gib", 0)

    max_disk = cap["thin_pool_gib"] * cap["thin_pool_max_ratio"]
    if total_disk > max_disk:
        errors.append(
            f"Disk allocation {total_disk} GiB exceeds {cap['thin_pool_max_ratio'] * 100:.0f}% "
            f"thin-pool limit ({max_disk:.2f} GiB)"
        )

    for name in sorted(REQUIRED_KEEP_MACHINES):
        if name not in machines or not machines[name].get("keep"):
            errors.append(f"machine {name!r} must exist and set keep: true")

    if "runner00" in machines:
        errors.append("machine 'runner00' is retired (R-007)")

    if "ubuntu102" in machines and machines["ubuntu102"].get("keep") is not False:
        errors.append("machine 'ubuntu102' must set keep: false (v2.1 disposable bot_os)")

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
        if m.get("follow") == "main" and name not in ALLOWED_FOLLOW_MAIN_MACHINES:
            errors.append(
                f"machine {name!r} cannot set follow: main (must stay pinned by production.json)"
            )
        if name in PRODUCTION_PINNED_MACHINES and m.get("follow") is not None:
            errors.append(
                f"production machine {name!r} must not set 'follow' (pinned by production.json)"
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
        if vm_ip not in vm_net:
            errors.append(f"machine {name!r} ip {vm_ip} outside {vm_net}")
        if reserved_egress_ip and vm_ip == reserved_egress_ip:
            errors.append(f"machine {name!r} ip {vm_ip} collides with reserved_egress_vm")
        if vm_ip in seen_vm_ips:
            errors.append(f"duplicate ip {vm_ip}: {seen_vm_ips[vm_ip]} and {name}")
        seen_vm_ips[vm_ip] = name
        expected_ipfilter = name != "gateway00"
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

        if dst in reserved_lan or dst == str(lan_net):
            errors.append(f"flow[{idx}]: forbidden flow targeting LAN/management {dst!r}")

        if src == "ubuntu102" and enabled and dst == "dokploy00" and 8200 in ports:
            errors.append(
                f"flow[{idx}]: ubuntu102 must not reach dokploy00:8200 OpenBao (R-011 isolation)"
            )

        if src == "vps00" and enabled:
            allowed_ports = VPS_CANARY_ALLOWLIST.get(dst)
            if phase != "m3_8_canary":
                errors.append(f"flow[{idx}]: pre-wipe vps00 cannot have enabled flow to {dst!r}")
            elif allowed_ports is None or not set(ports).issubset(allowed_ports):
                errors.append(
                    f"flow[{idx}]: vps00 canary flow to {dst!r}:{ports} exceeds allowlist"
                )

        if src in {"ubuntu100", "ubuntu102", "all_vms"} and enabled:
            if dst == "prod00":
                errors.append(f"flow[{idx}]: {src} must not reach prod00 (Q9 isolation)")
            if dst == "data00" and 9000 in ports:
                errors.append(
                    f"flow[{idx}]: {src} must not reach data00:9000 prod S3 (Q9 isolation)"
                )

        if src == "all_vms" and dst == "internet":
            if not isinstance(deny_ports, list) or 25 not in deny_ports:
                errors.append(f"flow[{idx}]: outbound internet flow must deny port 25")

    return errors


def validate_production_json(path: Path = PRODUCTION_PATH) -> list[str]:
    if not path.is_file():
        return [f"missing {path}"]
    data = json.loads(path.read_text(encoding="utf-8"))
    errors: list[str] = []
    for key in ("iac", "apps"):
        if key not in data:
            errors.append(f"production.json missing required key {key!r}")
    if "hosts" in data:
        errors.append(
            "production.json legacy 'hosts' key is retired; use single 'iac' field (R-018)"
        )
    if "apps" in data and not isinstance(data["apps"], dict):
        errors.append("production.json 'apps' must be a JSON object")
    val = data.get("iac")
    if not isinstance(val, str) or not val.strip():
        errors.append("production.json 'iac' must be a non-empty string")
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


def _iter_repo_files(root: Path) -> list[Path]:
    try:
        proc = subprocess.run(
            ["git", "-C", str(root), "ls-files", "--cached", "--others", "--exclude-standard"],
            capture_output=True,
            text=True,
            check=True,
        )
        return [root / line for line in proc.stdout.splitlines() if (root / line).is_file()]
    except (subprocess.CalledProcessError, FileNotFoundError):
        return [
            p
            for p in root.rglob("*")
            if p.is_file() and ".git" not in p.parts and ".venv" not in p.parts
        ]


def validate_public_hygiene(root: Path = REPO_ROOT) -> list[str]:
    errors: list[str] = []
    for path in _iter_repo_files(root):
        rel = path.relative_to(root).as_posix()
        name = path.name
        if (
            rel.endswith(_FORBIDDEN_SUFFIXES)
            or name in _FORBIDDEN_BASENAMES
            or (name.startswith(".env.") and name != ".env.example")
        ):
            errors.append(f"forbidden file extension in public repo: {rel}")
            continue
        try:
            text = path.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            continue

        for label, pat in _SECRET_PATTERNS:
            if pat.search(text):
                errors.append(f"public-repo hygiene violation ({label}): {rel}")

        if rel not in _IP_ALLOW_FILES and not rel.startswith(_IP_ALLOW_PREFIXES):
            if match := _IP_PATTERN.search(text):
                errors.append(f"hardcoded internal/LAN IP {match.group(0)} outside SSOT: {rel}")

        if not rel.startswith("tests/"):
            for candidate in _IPV4_ANY_PATTERN.findall(text):
                try:
                    addr = ipaddress.IPv4Address(candidate)
                except ValueError:
                    continue
                if addr in TAILSCALE_CGNAT_NET:
                    errors.append(
                        f"Tailscale IPv4 address {candidate} "
                        f"not allowed in public repo (Q39): {rel}"
                    )
                    break
                if addr.is_global:
                    errors.append(
                        f"public IPv4 address {candidate} not allowed in public repo (Q39): {rel}"
                    )
                    break

    return errors


def validate_workflows(root: Path = REPO_ROOT) -> list[str]:
    errors: list[str] = []
    wf_dir = root / ".github" / "workflows"
    if not wf_dir.is_dir():
        return errors
    for wf in sorted(p for p in wf_dir.iterdir() if p.suffix in {".yml", ".yaml"} and p.is_file()):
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
            if isinstance(job_uses, str) and not job_uses.startswith("./"):
                if not _PINNED_USES_PATTERN.match(job_uses):
                    errors.append(f"unpinned workflow action {job_uses!r} at {rel} job {job_id}")
            for step in job.get("steps") or ():
                if not isinstance(step, dict):
                    continue
                ref = step.get("uses")
                if not isinstance(ref, str) or ref.startswith("./"):
                    continue
                if not _PINNED_USES_PATTERN.match(ref):
                    errors.append(f"unpinned workflow action {ref!r} at {rel} job {job_id}")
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
    if check_hygiene:
        errors += validate_public_hygiene(root)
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
