"""Public-repository secret, IP/ULA, symlink, and CJK hygiene scanners."""

from __future__ import annotations

import ipaddress
import re
import subprocess
from pathlib import Path
from typing import Any

from lib.ssot import FACTS_PATH, REPO_ROOT, load_facts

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
_IP_ALLOW_PREFIXES = ("hosts/", "tests/")
_FORBIDDEN_SUFFIXES = (".tfstate", ".tfstate.backup", ".tfvars", ".tfvars.json", ".pem", ".key")
_FORBIDDEN_BASENAMES = frozenset({".env"})
_IPV4_ANY_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_TS_ULA_RE = re.compile(rf"\b{re.escape(_TAILSCALE_ULA_PREFIX)}[0-9a-f:]*", re.IGNORECASE)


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


def _iter_repo_files(root: Path) -> list[Path]:
    try:
        proc = subprocess.run(
            ["git", "-C", str(root), "ls-files", "--cached", "--others", "--exclude-standard"],
            capture_output=True,
            text=True,
            check=True,
        )
        return [
            root / line
            for line in proc.stdout.splitlines()
            if (root / line).is_file() or (root / line).is_symlink()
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
