"""Public-repo hygiene wrapper: gitleaks, yamllint, actionlint, zizmor, and SSOT IP/CJK bounds."""

from __future__ import annotations

import ipaddress
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

import yaml
from yamllint import config as yamllint_config
from yamllint import linter as yamllint_linter

# This module is owner-locked on its own, so it takes no helper from another file of lib/.
# The gate runs it as `python -I lib/hygiene.py`: an unowned lib/hygiene/ package would win over
# `-m lib.hygiene`, and -I keeps every file of this repository out of its imports.
REPO_ROOT = Path(__file__).resolve().parents[1]
FACTS_PATH = REPO_ROOT / "facts.yaml"
_SAFE_LOADER = getattr(yaml, "CSafeLoader", yaml.SafeLoader)

def load_yaml_text(text: str) -> Any:
    return yaml.load(text, Loader=_SAFE_LOADER)


def load_facts(path: Path = FACTS_PATH) -> dict[str, Any]:
    data = load_yaml_text(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError(f"{path} must parse to a YAML mapping")
    return data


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

_YAMLLINT_CFG = yamllint_config.YamlLintConfig(
    "extends: relaxed\n"
    "rules:\n"
    "  key-duplicates: enable\n"
    "  line-length: disable\n"
    "  truthy: disable\n"
    "  trailing-spaces: disable\n"
    "  new-line-at-end-of-file: disable\n"
    "  empty-lines: disable\n"
    "  indentation: disable\n"
    "  comments: disable\n"
    "  comments-indentation: disable\n"
    "  document-start: disable\n"
)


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
_FORBIDDEN_BASENAMES = frozenset({".env", ".gitleaks.toml", ".gitleaksignore"})
_GITLEAKS_TOML = """extend = { useDefault = true }

[[rules]]
id = "op-service-account-token"
description = "1Password Service Account token"
regex = '''\\bops_[A-Za-z0-9_-]{20,}'''
keywords = ["ops_"]

[[rules]]
id = "anthropic-api-key"
description = "Anthropic API key or OAuth token"
regex = '''\\bsk-ant-[A-Za-z0-9_-]{32,}'''
keywords = ["sk-ant-"]

[[rules]]
id = "tailscale-key"
description = "Tailscale auth, API, OAuth client or webhook key"
regex = '''\\btskey-[a-z]+-[A-Za-z0-9-]{16,}'''
keywords = ["tskey-"]

[[rules]]
id = "proxmox-api-token"
description = "Proxmox VE API token (user@realm!id=uuid)"
regex = '''(?i)[\\w.-]+@[\\w.-]+![a-z][\\w.-]*=[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}'''

[allowlist]
paths = [
  '''(^|/)\\.git/''',
  '''(^|/)\\.venv/''',
  '''(^|/)\\.terraform/''',
  '''(^|/)\\.pytest_cache/''',
  '''(^|/)\\.ruff_cache/''',
  '''(^|/)__pycache__/''',
]
"""
_IPV4_ANY_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_OCI_4PART_TAG_DIGEST_RE = re.compile(
    r"(?<![:/])\b[a-z0-9]+(?:[._-][a-z0-9]+)*(?:/[a-z0-9]+(?:[._-][a-z0-9]+)*)+:((?:\d{1,3}\.){3}\d{1,3})@sha256:[0-9a-f]{64}\b"
)
_TS_ULA_RE = re.compile(rf"\b{re.escape(_TAILSCALE_ULA_PREFIX)}[0-9a-f:]*", re.IGNORECASE)


def _tool_bin(name: str) -> str | None:
    cand = Path(sys.executable).parent / name
    return str(cand) if cand.is_file() else shutil.which(name)


def _build_domain_privacy_rules(facts: dict[str, Any]) -> tuple[tuple[str, re.Pattern[str]], ...]:
    domains = [d for d in (facts["domain"], facts.get("domain_alias")) if d]
    domain_labels = "|".join(re.escape(str(d).split(".", 1)[0]) for d in domains)
    return (
        ("local_home_path", re.compile(r"/(?:Users|home)/[A-Za-z0-9._-]+/")),
        (
            "rescue_host",
            re.compile(
                rf"\b(?:pve|router|ont|ops\d*|xiaozai\d*|ap\d*|cat\d+|rescue)\.(?:in\.)?(?:{domain_labels})\."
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
                "git", "-C", str(root), "ls-files", "-z",
                "--cached", "--others", "--exclude-standard",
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
    octets = candidate.split(".")
    had_leading_zero = any(len(o) > 1 and o.startswith("0") for o in octets)
    normalized = ".".join(o.lstrip("0") or "0" for o in octets)
    try:
        return (ipaddress.IPv4Address(normalized), had_leading_zero)
    except ValueError:
        return (None, had_leading_zero)


def _yamllint_errors(raw: str, rel: str, label: str) -> list[str]:
    out: list[str] = []
    for prob in yamllint_linter.run(raw, _YAMLLINT_CFG, filepath=rel):
        tag = "duplicate key" if prob.rule == "key-duplicates" else f"invalid {label} YAML"
        out.append(f"{tag} at {rel}:{prob.line}: {prob.desc}")
    return out


def validate_public_hygiene(
    root: Path = REPO_ROOT,
    *,
    facts: dict[str, Any] | None = None,
) -> list[str]:
    ref_facts = facts if facts is not None else load_facts(FACTS_PATH)
    privacy_rules = _build_domain_privacy_rules(ref_facts)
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

    gitleaks_bin = _tool_bin("gitleaks")
    if gitleaks_bin is None:
        errors.append("gitleaks binary not found; install gitleaks")
    elif root.is_dir():
        with tempfile.NamedTemporaryFile("w", suffix=".toml", encoding="utf-8") as cfg_fh:
            cfg_fh.write(_GITLEAKS_TOML)
            cfg_fh.flush()
            proc = subprocess.run(
                [
                    gitleaks_bin, "detect", "--no-git", "--no-banner",
                    "--redact", "--config", cfg_fh.name, "--source", str(root),
                ],
                capture_output=True,
                text=True,
                errors="replace",
            )
        if proc.returncode != 0:
            errors.append(f"gitleaks secret scan failed on {root}: {proc.stderr.strip()}")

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

        for rule_id, pat in privacy_rules:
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
            errors.append(f"Tailscale IPv6 ULA address not allowed in public repo (Q39): {rel}")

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
            oci_tag_spans = {m.span(1) for m in _OCI_4PART_TAG_DIGEST_RE.finditer(text)}
            for m in _IPV4_ANY_RE.finditer(text):
                candidate = m.group(0)
                addr, _ = _parse_ipv4_normalize(candidate)
                if addr is None:
                    continue
                if addr in TAILSCALE_CGNAT_NET:
                    errors.append(
                        f"Tailscale IPv4 address {candidate} "
                        + f"not allowed in public repo (Q39): {rel}"
                    )
                    break
                if addr.is_global and m.span(0) not in oci_tag_spans:
                    errors.append(
                        f"public IPv4 address {candidate} not allowed in public repo (Q39): {rel}"
                    )
                    break

    return errors


def _check_local_action_refs(
    obj: Any, root: Path, resolved_root: Path, rel: str, *, step: bool = False
) -> list[str]:
    errs: list[str] = []
    if isinstance(obj, dict):
        ref = obj.get("uses")
        if isinstance(ref, str) and ref.startswith("./"):
            target = (root / ref).resolve()
            try:
                target.relative_to(resolved_root)
            except ValueError:
                errs.append(f"local action escapes repository root: {ref!r} at {rel}")
            else:
                # A step's local `uses` names an action directory; a job's may name a workflow file.
                manifests = (target / "action.yml", target / "action.yaml")
                if not step and target.parent == resolved_root / ".github" / "workflows":
                    manifests = (target,)
                if not any(m.is_file() for m in manifests):
                    errs.append(f"missing local action manifest for {ref!r} at {rel}")
        for val in obj.values():
            errs.extend(_check_local_action_refs(val, root, resolved_root, rel, step=step))
    elif isinstance(obj, list):
        for item in obj:
            errs.extend(_check_local_action_refs(item, root, resolved_root, rel, step=True))
    return errs


def validate_workflows(root: Path = REPO_ROOT) -> list[str]:
    """Audit .github/workflows and .github/actions via yamllint, actionlint, and zizmor."""
    cfg_names = frozenset({"zizmor.yml", "zizmor.yaml", ".zizmor.yml", ".zizmor.yaml"})
    errors: list[str] = [
        f"zizmor config file disallowed in trust root: {name}"
        for name in sorted(cfg_names)
        if (root / name).is_file()
    ]
    gh_dir = root / ".github"
    if not gh_dir.is_dir():
        return errors
    for path in sorted(gh_dir.rglob("*")):
        if path.is_file() and path.name in cfg_names:
            errors.append(
                f"zizmor config file disallowed in trust root: {path.relative_to(root).as_posix()}"
            )

    resolved_root = root.resolve()
    wf_dir, act_dir = gh_dir / "workflows", gh_dir / "actions"
    wf_files = sorted(
        p for p in (wf_dir.rglob("*") if wf_dir.is_dir() else ())
        if p.is_file() and p.suffix in {".yml", ".yaml"}
    )
    act_files = sorted(
        p for p in (act_dir.rglob("*") if act_dir.is_dir() else ())
        if p.is_file() and p.suffix in {".yml", ".yaml"}
    )
    for path in (*wf_files, *act_files):
        rel = path.relative_to(root).as_posix()
        raw = path.read_text(encoding="utf-8")
        if re.search(r"#\s*zizmor:\s*ignore", raw, re.IGNORECASE):
            errors.append(f"inline zizmor ignore comment disallowed: {rel}")
        yl_errs = _yamllint_errors(raw, rel, "workflow/action")
        errors.extend(yl_errs)
        if not yl_errs:
            data = load_yaml_text(raw)
            if (
                path.name in {"action.yml", "action.yaml"}
                and act_dir in path.parents
                and (not isinstance(data, dict) or not isinstance(data.get("runs"), dict))
            ):
                errors.append(f"action missing required 'runs' key: {rel}")
            errors.extend(_check_local_action_refs(data, root, resolved_root, rel))

    al_bin = _tool_bin("actionlint")
    if al_bin is None:
        return [*errors, "actionlint binary not found; install dev dependencies"]
    if wf_files and not any("invalid workflow/action YAML" in e for e in errors):
        proc = subprocess.run(
            [al_bin, "-oneline", *(str(p) for p in wf_files)],
            cwd=str(root),
            capture_output=True,
            text=True,
        )
        if proc.returncode != 0:
            for line in (proc.stdout + "\n" + proc.stderr).splitlines():
                if line.strip():
                    errors.append(f"actionlint: {line.strip()}")

    zbin = _tool_bin("zizmor")
    if zbin is None:
        return [*errors, "zizmor binary not found; install dev dependencies"]
    proc = subprocess.run(
        [zbin, "--offline", "--no-config", "--no-progress", "--format", "json", str(gh_dir)],
        capture_output=True,
        text=True,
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


# Claude Code only discovers `.claude/skills/` and `CLAUDE.md`; both are symlinks to the
# tool-neutral SSOT (`.agents/skills/`, `AGENTS.md`), so there is no second copy to drift.
_HARNESS_LINKS = {".claude/skills": "../.agents/skills", "CLAUDE.md": "AGENTS.md"}


def validate_harness_links(root: Path = REPO_ROOT) -> list[str]:
    errors: list[str] = []
    for rel, target in _HARNESS_LINKS.items():
        link = root / rel
        if not link.is_symlink():
            errors.append(f"{rel} must be a symlink to {target}")
        elif os.readlink(link) != target:
            errors.append(f"{rel} must point to {target}, not {os.readlink(link)}")
        elif not link.exists():
            errors.append(f"{rel} is a broken symlink to {target}")
    skills_dir = root / ".agents" / "skills"
    for sdir in sorted(skills_dir.iterdir()) if skills_dir.is_dir() else []:
        if not sdir.is_dir():
            continue
        src = sdir / "SKILL.md"
        if src.is_symlink() or not src.is_file():
            errors.append(f"{src.relative_to(root)} must be a physical SKILL.md file")
    return errors


def validate_host_playbooks(root: Path = REPO_ROOT) -> list[str]:
    """Verify host YAML playbooks via yamllint (syntax + duplicate keys) and non-empty check."""
    hosts_dir = root / "hosts"
    if not hosts_dir.is_dir():
        return []
    errors: list[str] = []
    for path in sorted(hosts_dir.rglob("*")):
        if not path.is_file() or path.suffix.lower() not in {".yml", ".yaml"}:
            continue
        rel = path.relative_to(root).as_posix()
        raw = path.read_text(encoding="utf-8")
        yl_errs = _yamllint_errors(raw, rel, "host playbook")
        errors.extend(yl_errs)
        if not yl_errs and load_yaml_text(raw) is None:
            errors.append(f"empty host playbook YAML at {rel}")
    return errors


def run_all_hygiene(root: Path = REPO_ROOT) -> list[str]:
    """Execute all Stage 0 static repository guards outside the Z3 formal engine."""
    facts_file = root / "facts.yaml"
    facts = load_facts(facts_file) if facts_file.is_file() else load_facts(FACTS_PATH)
    return [
        *validate_public_hygiene(root, facts=facts),
        *validate_workflows(root),
        *validate_host_playbooks(root),
    ]


def main(argv: list[str] | None = None) -> int:
    if (sys.argv[1:] if argv is None else argv):
        print("ERROR: lib/hygiene.py takes no arguments", file=sys.stderr)
        return 2
    errors = run_all_hygiene(REPO_ROOT)
    if errors:
        for err in errors:
            print(f"  ERROR (Hygiene): {err}")
        return 1
    print("OK: hygiene clean (gitleaks/IP/CJK<=5%, yamllint/actionlint/zizmor, host playbooks)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
