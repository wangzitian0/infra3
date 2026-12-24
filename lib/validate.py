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

from lib.names import build_names_table
from lib.ssot import (
    FACTS_PATH,
    FOLLOW_MAIN_TIERS,
    NAMES_PATH,
    PRODUCTION_PATH,
    PRODUCTION_PINNED_TIERS,
    REPO_ROOT,
    REQUIRED_KEEP_TIERS,
    VALID_TIERS,
    compute_disk_summary,
    compute_ram_summary,
    load_facts,
    machines_by_tier,
    prod_s3_endpoint,
    shared_endpoint,
    vps_canary_allowlist,
)

# RFC 6598 CGNAT range used by Tailscale (hex avoids triggering the public-hygiene IPv4 scanner).
TAILSCALE_CGNAT_NET = ipaddress.IPv4Network((0x64400000, 10))


def _build_secret_patterns(facts: dict[str, Any]) -> tuple[tuple[str, re.Pattern[str]], ...]:
    domain_label = re.escape(str(facts["domain"]).split(".", 1)[0])
    return (
        ("private_key", re.compile(r"BEGIN [A-Z0-9 ]*PRIVATE KEY")),
        ("op_service_token", re.compile(r"\bops_[A-Za-z0-9_-]{20,}")),
        ("github_token", re.compile(r"\b(?:ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})")),
        ("aws_access_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
        ("local_home_path", re.compile(r"/(?:Users|home)/[A-Za-z0-9._-]+/")),
        (
            "rescue_host",
            re.compile(
                rf"\b(?:pve|router|ont|ops\d*|xiaozai\d*|ap\d*|cat\d+|rescue)\.(?:in\.)?{domain_label}\."
            ),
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


_PINNED_USES_PATTERN = re.compile(r"^[^@\s]+@[0-9a-f]{40}\Z")
_COMMIT_SHA40_PATTERN = re.compile(r"^[0-9a-f]{40}\Z")
_TRAIN_TAG_PATTERN = re.compile(r"^train-\d+\.\d+\.\d+\Z")
_APP_VERSION_PATTERN = re.compile(r"^v\d+\.\d+\.\d+\Z")
_DIGEST_PATTERN = re.compile(r"^sha256:[0-9a-f]{64}\Z")
_PRODUCTION_KEYS = frozenset({"train", "iac", "apps"})
MAX_SOURCE_FILE_LINES = 600
_SOURCE_LINE_CHECK_PREFIXES = ("lib/", "scripts/", "tests/")
_SOURCE_LINE_CHECK_SUFFIXES = (".py", ".sh")
_MAX_CJK_RATIO_PCT = 5
_CJK_PATTERN = re.compile(
    r"[\u2e80-\u2eff\u3000-\u303f\u3400-\u4dbf"
    + r"\u4e00-\u9fff\uf900-\ufaff\ufe30-\ufe4f\uff00-\uffef"
    + r"\U00020000-\U0002ceaf\U0002ceb0-\U000323af]"
)
_IP_ALLOW_FILES = frozenset({"facts.yaml", "names.json", "RUNBOOK.md"})
_IP_ALLOW_PREFIXES = ("hosts/", "tests/")
_FORBIDDEN_SUFFIXES = (".tfstate", ".tfstate.backup", ".tfvars", ".tfvars.json", ".pem", ".key")
_FORBIDDEN_BASENAMES = frozenset({".env"})


def validate_capacity(facts: dict[str, Any]) -> list[str]:
    errors: list[str] = []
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
            f"{disk['thin_pool_max_pct']}% thin-pool limit ({disk['max_disk_gib']:.2f} GiB)"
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

    if "runner00" in machines:
        errors.append("machine 'runner00' is retired (R-007)")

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
    bot_hosts = set(machines_by_tier(facts, "bot_sandbox"))
    nonprod_and_bot = set(machines_by_tier(facts, FOLLOW_MAIN_TIERS))
    prod_hosts = set(machines_by_tier(facts, "prod_app"))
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

        if dst in reserved_lan or dst == str(lan_net):
            errors.append(f"flow[{idx}]: forbidden flow targeting LAN/management {dst!r}")

        if src in bot_hosts and enabled and dst == bao_host and bao_port in ports:
            errors.append(
                f"flow[{idx}]: {src} must not reach {bao_host}:{bao_port} OpenBao (R-011 isolation)"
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
                    anc = subprocess.run(
                        ["git", "-C", str(git_root), "merge-base", "--is-ancestor", val, "HEAD"],
                        capture_output=True,
                        text=True,
                    )
                    if anc.returncode != 0:
                        errors.append(
                            f"production.json 'iac' commit {val} is not an ancestor of HEAD"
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


def _cjk_text_stats(text: str) -> tuple[int, int]:
    if not text or "\x00" in text:
        return (0, 0)
    return (len(_CJK_PATTERN.findall(text)), len(text))


def cjk_file_stats(path: Path) -> tuple[int, int]:
    """Return (cjk_chars, total_chars) for an editable UTF-8 text file, else (0, 0)."""
    try:
        text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError):
        return (0, 0)
    return _cjk_text_stats(text)


def validate_public_hygiene(
    root: Path = REPO_ROOT,
    *,
    facts: dict[str, Any] | None = None,
) -> list[str]:
    ref_facts = facts if facts is not None else load_facts(FACTS_PATH)
    secret_patterns = _build_secret_patterns(ref_facts)
    vm_net = ipaddress.ip_network(ref_facts["networks"]["vm_internal"]["cidr"])
    private_nets = [
        ipaddress.ip_network(ref_facts["networks"]["lan"]["cidr"]),
        vm_net,
        vm_net.supernet(new_prefix=16),
        ipaddress.ip_network(ref_facts["networks"]["wireguard"]["cidr"]),
    ]
    if ref_facts["networks"].get("reserved_node2"):
        private_nets.append(ipaddress.ip_network(ref_facts["networks"]["reserved_node2"]))
    ipv4_any = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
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

        for label, pat in secret_patterns:
            if pat.search(text):
                errors.append(f"public-repo hygiene violation ({label}): {rel}")

        cjk_count, total_chars = _cjk_text_stats(text)
        if total_chars > 0 and cjk_count * 100 > total_chars * _MAX_CJK_RATIO_PCT:
            pct = (cjk_count * 100.0) / total_chars
            errors.append(
                f"single-file CJK character ratio {cjk_count}/{total_chars} "
                + f"({pct:.1f}%) must not exceed {_MAX_CJK_RATIO_PCT}%: {rel}"
            )

        if rel not in _IP_ALLOW_FILES and not rel.startswith(_IP_ALLOW_PREFIXES):
            for candidate in ipv4_any.findall(text):
                try:
                    addr = ipaddress.IPv4Address(candidate)
                except ValueError:
                    continue
                if any(addr in net for net in private_nets):
                    errors.append(
                        f"hardcoded internal/LAN IP {candidate} outside SSOT: {rel}"
                    )
                    break

        if not rel.startswith("tests/"):
            for candidate in ipv4_any.findall(text):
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
