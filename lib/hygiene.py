"""Public-repository secret, IP/ULA, symlink, and CJK hygiene scanners."""

from __future__ import annotations

import ipaddress
import json
import re
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

import yaml

from lib.ssot import FACTS_PATH, REPO_ROOT, load_facts

_PKG_MODULES = frozenset({
    "ansible.builtin.apt", "apt", "ansible.builtin.package", "package",
    "ansible.builtin.dnf", "dnf", "ansible.builtin.yum", "yum",
})
_SVC_MODULES = frozenset({
    "ansible.builtin.service", "service", "ansible.builtin.systemd", "systemd",
    "ansible.builtin.systemd_service", "systemd_service",
})
_COPY_MODULES = frozenset({
    "ansible.builtin.copy", "copy",
})


def iter_ansible_tasks(obj: Any) -> list[dict[str, Any]]:
    """Flatten Ansible tasks across plays, pre/post tasks, handlers, and blocks."""
    tasks: list[dict[str, Any]] = []
    if isinstance(obj, list):
        for item in obj:
            tasks.extend(iter_ansible_tasks(item))
    elif isinstance(obj, dict):
        for key in ("pre_tasks", "tasks", "post_tasks", "handlers", "block", "rescue", "always"):
            if key in obj:
                tasks.extend(iter_ansible_tasks(obj[key]))
        if any(k in obj for k in (*_PKG_MODULES, *_SVC_MODULES, *_COPY_MODULES)):
            tasks.append(obj)
    return tasks

# RFC 6598 CGNAT range used by Tailscale (hex avoids triggering the public-hygiene IPv4 scanner).
TAILSCALE_CGNAT_NET = ipaddress.IPv4Network((0x64400000, 10))
_TAILSCALE_ULA_PREFIX = ":".join(("fd7a", "115c", "a1e0")) + ":"
_MAX_CJK_RATIO_PCT = 5
_CJK_PATTERN = re.compile(
    r"[\u2e80-\u2eff\u3000-\u303f\u3400-\u4dbf"
    + r"\u4e00-\u9fff\uf900-\ufaff\ufe30-\ufe4f\uff00-\uffef"
    + r"\U00020000-\U0002ceaf\U0002ceb0-\U000323af]"
)
_IP_ALLOW_FILES = frozenset({"facts.yaml", "names.json", "RUNBOOK.md"})
_IP_ALLOW_PREFIXES = ("tests/",)
_FORBIDDEN_SUFFIXES = (".tfstate", ".tfstate.backup", ".tfvars", ".tfvars.json", ".pem", ".key")
_FORBIDDEN_BASENAMES = frozenset({".env"})
_IPV4_ANY_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_TS_ULA_RE = re.compile(rf"\b{re.escape(_TAILSCALE_ULA_PREFIX)}[0-9a-f:]*", re.IGNORECASE)


def _build_hygiene_rules(facts: dict[str, Any]) -> tuple[tuple[str, re.Pattern[str]], ...]:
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


def _iter_repo_files(root: Path) -> list[Path]:
    try:
        proc = subprocess.run(
            [
                "git",
                "-C",
                str(root),
                "ls-files",
                "-z",
                "--cached",
                "--others",
                "--exclude-standard",
            ],
            capture_output=True,
            text=True,
            check=True,
        )
        return [
            root / line
            for line in proc.stdout.split("\0")
            if line and ((root / line).is_file() or (root / line).is_symlink())
        ]
    except (subprocess.CalledProcessError, FileNotFoundError):
        return [
            p
            for p in root.rglob("*")
            if (p.is_file() or p.is_symlink()) and ".git" not in p.parts and ".venv" not in p.parts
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


def _parse_ipv4_normalize(candidate: str) -> tuple[ipaddress.IPv4Address | None, bool]:
    """Return (parsed_addr, had_leading_zero) for a dotted-quad string."""
    octets = candidate.split(".")
    had_leading_zero = any(len(o) > 1 and o.startswith("0") for o in octets)
    normalized = ".".join(o.lstrip("0") or "0" for o in octets)
    try:
        return (ipaddress.IPv4Address(normalized), had_leading_zero)
    except ValueError:
        return (None, had_leading_zero)


def validate_public_hygiene(
    root: Path = REPO_ROOT,
    *,
    facts: dict[str, Any] | None = None,
) -> list[str]:
    ref_facts = facts if facts is not None else load_facts(FACTS_PATH)
    hygiene_rules = _build_hygiene_rules(ref_facts)
    vm_net = ipaddress.ip_network(ref_facts["networks"]["vm_internal"]["cidr"])
    private_nets = [
        ipaddress.ip_network(ref_facts["networks"]["lan"]["cidr"]),
        vm_net,
        vm_net.supernet(new_prefix=16),
        ipaddress.ip_network(ref_facts["networks"]["wireguard"]["cidr"]),
    ]
    if ref_facts["networks"].get("reserved_node2"):
        private_nets.append(ipaddress.ip_network(ref_facts["networks"]["reserved_node2"]))
    resolved_root = root.resolve()
    errors: list[str] = []
    for path in _iter_repo_files(root):
        rel = path.relative_to(root).as_posix()
        if path.is_symlink():
            if not path.exists():
                errors.append(f"broken symlink in public repo: {rel}")
                continue
            try:
                path.resolve(strict=True).relative_to(resolved_root)
            except ValueError:
                errors.append(f"symlink escapes repository root: {rel}")
                continue
        name = path.name
        if (
            rel.endswith(_FORBIDDEN_SUFFIXES)
            or name in _FORBIDDEN_BASENAMES
            or (name.startswith(".env.") and name != ".env.example")
        ):
            errors.append(f"forbidden file extension in public repo: {rel}")
            continue
        if not path.is_file():
            continue
        try:
            text = path.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError):
            continue

        for rule_id, pat in hygiene_rules:
            if pat.search(text):
                errors.append(f"public-repo hygiene violation ({rule_id}): {rel}")

        cjk_count, total_chars = _cjk_text_stats(text)
        if total_chars > 0 and cjk_count * 100 > total_chars * _MAX_CJK_RATIO_PCT:
            pct = (cjk_count * 100.0) / total_chars
            errors.append(
                f"single-file CJK character ratio {cjk_count}/{total_chars} "
                + f"({pct:.1f}%) must not exceed {_MAX_CJK_RATIO_PCT}%: {rel}"
            )

        if not rel.startswith("tests/") and _TS_ULA_RE.search(text):
            errors.append(
                f"Tailscale IPv6 ULA address not allowed in public repo (Q39): {rel}"
            )

        if rel not in _IP_ALLOW_FILES and not rel.startswith(_IP_ALLOW_PREFIXES):
            for candidate in _IPV4_ANY_RE.findall(text):
                addr, had_zero = _parse_ipv4_normalize(candidate)
                if addr is None:
                    continue
                if any(addr in net for net in private_nets):
                    suffix = " (zero-padded)" if had_zero else ""
                    errors.append(
                        f"hardcoded internal/LAN IP {candidate}{suffix} outside SSOT: {rel}"
                    )
                    break

        if not rel.startswith("tests/"):
            for candidate in _IPV4_ANY_RE.findall(text):
                addr, _ = _parse_ipv4_normalize(candidate)
                if addr is None:
                    continue
                if addr in TAILSCALE_CGNAT_NET:
                    errors.append(
                        f"Tailscale IPv4 address {candidate} "
                        + f"not allowed in public repo (Q39): {rel}"
                    )
                    break
                if addr.is_global:
                    errors.append(
                        f"public IPv4 address {candidate} not allowed in public repo (Q39): {rel}"
                    )
                    break

    return errors


def _zizmor_bin() -> str | None:
    cand = Path(sys.executable).parent / "zizmor"
    return str(cand) if cand.is_file() else shutil.which("zizmor")


def _walk_yaml_uses(obj: Any) -> list[str]:
    out: list[str] = []
    if isinstance(obj, dict):
        uses = obj.get("uses")
        if isinstance(uses, str):
            out.append(uses)
        for v in obj.values():
            out.extend(_walk_yaml_uses(v))
    elif isinstance(obj, list):
        for item in obj:
            out.extend(_walk_yaml_uses(item))
    return out


class _UniqueKeySafeLoader(yaml.SafeLoader):
    """SafeLoader that rejects duplicate YAML mapping keys (matching GitHub Actions)."""


def _construct_unique_mapping(
    loader: _UniqueKeySafeLoader, node: yaml.nodes.MappingNode, deep: bool = False
) -> dict[object, object]:
    mapping: dict[object, object] = {}
    for key_node, value_node in node.value:
        key = loader.construct_object(key_node, deep=deep)
        if key in mapping:
            raise yaml.constructor.ConstructorError(
                "while constructing a mapping",
                node.start_mark,
                f"found duplicate key {key!r}",
                key_node.start_mark,
            )
        mapping[key] = loader.construct_object(value_node, deep=deep)
    return mapping


_UniqueKeySafeLoader.add_constructor(
    yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, _construct_unique_mapping
)


def validate_workflows(root: Path = REPO_ROOT) -> list[str]:
    """Audit .github/workflows and .github/actions via strict YAML checks + zizmor --no-config."""
    cfg_names = frozenset({"zizmor.yml", "zizmor.yaml", ".zizmor.yml", ".zizmor.yaml"})
    errors: list[str] = []
    for name in sorted(cfg_names):
        cfg = root / name
        if cfg.is_file():
            errors.append(f"zizmor config file disallowed in trust root: {name}")
    gh_dir = root / ".github"
    if not gh_dir.is_dir():
        return errors
    for path in sorted(gh_dir.rglob("*")):
        if path.is_file() and path.name in cfg_names:
            errors.append(
                f"zizmor config file disallowed in trust root: {path.relative_to(root).as_posix()}"
            )
    resolved_root = root.resolve()
    wf_dir = gh_dir / "workflows"
    act_dir = gh_dir / "actions"
    yaml_files = sorted(
        p
        for base in (wf_dir, act_dir)
        if base.is_dir()
        for p in base.rglob("*")
        if p.is_file() and p.suffix in {".yml", ".yaml"}
    )
    for path in yaml_files:
        rel = path.relative_to(root).as_posix()
        raw = path.read_text(encoding="utf-8")
        if re.search(r"#\s*zizmor:\s*ignore", raw, re.IGNORECASE):
            errors.append(f"inline zizmor ignore comment disallowed: {rel}")
        try:
            data = yaml.load(raw, Loader=_UniqueKeySafeLoader)  # noqa: S506
        except yaml.YAMLError as exc:
            errors.append(f"invalid workflow/action YAML at {rel}: {exc}")
            continue
        if not isinstance(data, dict):
            errors.append(f"workflow/action YAML must be a mapping: {rel}")
            continue
        if path.parent == wf_dir and not (
            ("on" in data or True in data) and isinstance(data.get("jobs"), dict)
        ):
            errors.append(f"workflow missing required 'on'/'jobs' keys: {rel}")
        elif (
            path.name in {"action.yml", "action.yaml"}
            and act_dir in path.parents
            and not isinstance(data.get("runs"), dict)
        ):
            errors.append(f"action missing required 'runs' key: {rel}")
        for ref in _walk_yaml_uses(data):
            if not ref.startswith("./"):
                continue
            target = (root / ref).resolve()
            try:
                target.relative_to(resolved_root)
            except ValueError:
                errors.append(f"local action escapes repository root: {ref!r} at {rel}")
                continue
            if not any((target / f).is_file() for f in ("action.yml", "action.yaml")):
                errors.append(f"missing local action manifest for {ref!r} at {rel}")
    zbin = _zizmor_bin()
    if zbin is None:
        return [*errors, "zizmor binary not found; install dev dependencies"]
    proc = subprocess.run(
        [zbin, "--offline", "--no-config", "--no-progress", "--format", "json", str(gh_dir)],
        capture_output=True, text=True,
    )
    if "failed to validate" in proc.stderr:
        errors.append(f"zizmor validation warning: {proc.stderr.strip()}")
    if proc.stdout.strip():
        try:
            findings = json.loads(proc.stdout)
        except json.JSONDecodeError:
            return [*errors, f"zizmor output unparseable (rc={proc.returncode})"]
    elif proc.returncode != 0:
        return [*errors, f"zizmor failed (rc={proc.returncode}): {proc.stderr.strip()}"]
    else:
        findings = []
    for item in findings:
        ident = item.get("ident", "")
        sev = (item.get("determinations") or {}).get("severity", "")
        if ident in {"unpinned-uses", "unpinned-images"} or sev == "High":
            locs = item.get("locations") or [{}]
            vpath = (((locs[0].get("symbolic") or {}).get("key") or {}).get("Local") or {}).get(
                "verbatim_path", ""
            )
            errors.append(f"zizmor {ident} ({sev}) at {vpath}: {item.get('desc', '')}")
    return errors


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


def validate_host_playbooks(root: Path = REPO_ROOT) -> list[str]:
    """Verify host YAML playbooks parse cleanly as non-empty YAML mappings or lists."""
    hosts_dir = root / "hosts"
    if not hosts_dir.is_dir():
        return []
    errors: list[str] = []
    for path in sorted(hosts_dir.rglob("*")):
        if not path.is_file() or path.suffix.lower() not in {".yml", ".yaml"}:
            continue
        rel = path.relative_to(root).as_posix()
        try:
            data = yaml.safe_load(path.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, yaml.YAMLError) as exc:
            errors.append(f"invalid host playbook YAML at {rel}: {exc}")
            continue
        if data is None:
            errors.append(f"empty host playbook YAML at {rel}")
    return errors


def sync_skill_mirrors(root: Path = REPO_ROOT) -> None:
    """One-way sync from .agents/skills/<name>/SKILL.md to .claude/skills/<name>/SKILL.md."""
    agents_dir, claude_dir = root / ".agents" / "skills", root / ".claude" / "skills"
    if not agents_dir.is_dir():
        return
    if claude_dir.is_symlink():
        claude_dir.unlink()
    skills = sorted(p for p in agents_dir.iterdir() if p.is_dir() and not p.is_symlink())
    names = {p.name for p in skills}
    claude_dir.mkdir(parents=True, exist_ok=True)
    for sdir in skills:
        src = sdir / "SKILL.md"
        if src.is_symlink():
            raise ValueError(f"refusing to mirror symlinked skill source: {src}")
        if not src.is_file():
            continue
        dst_dir = claude_dir / sdir.name
        if dst_dir.is_symlink():
            dst_dir.unlink()
        dst_dir.mkdir(parents=True, exist_ok=True)
        dst = dst_dir / "SKILL.md"
        src_bytes = src.read_bytes()
        if dst.is_symlink():
            dst.unlink()
        if not dst.is_file() or dst.read_bytes() != src_bytes:
            dst.write_bytes(src_bytes)
    for cdir in sorted(claude_dir.iterdir()):
        if cdir.name not in names:
            if cdir.is_symlink() or cdir.is_file():
                cdir.unlink()
            elif cdir.is_dir():
                shutil.rmtree(cdir)


def run_all_hygiene(root: Path = REPO_ROOT) -> list[str]:
    """Execute all Stage 0 static repository guards outside the Z3 formal engine."""
    facts_file = root / "facts.yaml"
    facts = load_facts(facts_file) if facts_file.is_file() else load_facts(FACTS_PATH)
    errors: list[str] = []
    errors.extend(validate_public_hygiene(root, facts=facts))
    errors.extend(validate_workflows(root))
    errors.extend(validate_host_playbooks(root))
    return errors


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    if "--sync-skills" in args:
        sync_skill_mirrors(REPO_ROOT)
        print("OK: synced .claude/skills/ from .agents/skills/")
        return 0
    errors = run_all_hygiene(REPO_ROOT)
    if errors:
        for err in errors:
            print(f"  ERROR (Hygiene): {err}")
        return 1
    print(
        "OK: hygiene clean (secrets/IP/CJK<=5%, workflows/zizmor, host playbooks)"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
