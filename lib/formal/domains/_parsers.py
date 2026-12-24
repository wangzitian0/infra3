"""Shared HCL, shell, and Ansible YAML sanitization helpers for Gate B checks."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

import yaml

from lib.formal.domains.capacity_ssot import _strip_hcl_comments

_VM_RESOURCE_RE = re.compile(
    r'resource\s+"proxmox_virtual_environment_vm"\s+"([^"]+)"\s*\{'
)
_HEREDOC_START_RE = re.compile(r"<<-?\s*['\"]?([A-Za-z_][A-Za-z0-9_]*)['\"]?")
_TRUTHY_STRS = frozenset({"true", "yes", "1", "on"})
_TS_SHELL_INSTALL_RE = re.compile(
    r"(?:\b(?:apt(?:-get)?|dnf|yum)\b[^\n;|]*\binstall\b[^\n;|]*\btailscaled?\b"
    r"|\b(?:curl|wget)\b[^\n;|]*tailscale\.com/install\.sh"
    r"|\bsystemctl\b[^\n;|]*\b(?:enable|start|restart|reload)\b[^\n;|]*\btailscaled\b"
    r"|\bservice\s+tailscaled\s+(?:start|restart|reload)\b"
    r"|\bdpkg\b[^\n;|]*(?:\s-i|\s--install)\s[^\n;|]*tailscale"
    r"|\btailscale\s+(?:up|login)\b"
    r"|/usr/sbin/tailscaled\b"
    r"|(?:^|[;&|]\s*|-c\s+[\"']?\s*)(?:(?:nohup|setsid|env|exec)\s+)*tailscaled(?:\s|$|&|;|\"|'))",
    re.IGNORECASE,
)
_RUSTFS_IMG_LINE_RE = re.compile(
    r"(?:image\s*[:=]\s*[\"']?(?:[\w.:-]+/)*rustfs(?:/rustfs)?:([^\s\"',\]}]+)"
    r"|\brustfs/rustfs:([^\s\"',\]}]+))",
    re.IGNORECASE,
)
_CODE_KV_KEYS = (
    "STORAGE_HALT_PCT",
    "MAX_DAILY_INGEST_GROWTH_PCT",
    "PROD_BACKUP_INTERVAL_HOURS",
    "PROD_BACKUP_MAX_RUN_HOURS",
    "NONPROD_BACKUP_INTERVAL_HOURS",
    "NONPROD_BACKUP_MAX_RUN_HOURS",
    "AUTO_INTEGRITY_VERIFY_HOURS",
    "RETRY_BREAKER_LIMIT",
    "EGRESS_RECALL_DELAY_SEC",
)
_ALERT_KV_KEYS = (
    "STORAGE_WARN_PCT",
    "OPERATOR_REACTION_DAYS",
    "DAILY_BACKUP_STALE_ALERT_HOURS",
    "WEEKLY_BACKUP_STALE_ALERT_HOURS",
    "ERROR_PAGE_THRESHOLD",
    "WORM_RETENTION_DAYS",
)
_ALERT_NAME_TOKENS = ("alert", "watchdog", "monitor")
_PKG_MODULES = (
    "ansible.builtin.apt",
    "apt",
    "ansible.builtin.package",
    "package",
    "ansible.builtin.dnf",
    "dnf",
    "ansible.builtin.yum",
    "yum",
)
_SVC_MODULES = (
    "ansible.builtin.service",
    "service",
    "ansible.builtin.systemd",
    "systemd",
    "ansible.builtin.systemd_service",
    "systemd_service",
)
_SHELL_MODULES = (
    "ansible.builtin.shell",
    "shell",
    "ansible.builtin.command",
    "command",
    "ansible.builtin.raw",
    "raw",
    "ansible.builtin.script",
    "script",
)


def strip_shell_comments(text: str) -> str:
    """Collapse line continuations and drop full-line or unquoted inline '#' comments."""
    joined = re.sub(r"\\\r?\n", " ", text)
    out_lines: list[str] = []
    for line in joined.splitlines():
        quote: str | None = None
        cut = len(line)
        i = 0
        while i < len(line):
            ch = line[i]
            if ch == "\\" and quote != "'" and i + 1 < len(line):
                i += 2
                continue
            if quote:
                if ch == quote:
                    quote = None
            elif ch in {"'", '"'}:
                quote = ch
            elif ch == "#" and (i == 0 or line[i - 1].isspace()):
                cut = i
                break
            i += 1
        out_lines.append(line[:cut])
    return "\n".join(out_lines)


def _skip_heredoc(text: str, start: int) -> int | None:
    m = _HEREDOC_START_RE.match(text, start)
    if not m:
        return None
    marker = m.group(1)
    nl = text.find("\n", m.end())
    idx = len(text) if nl == -1 else nl + 1
    while idx < len(text):
        nl_end = text.find("\n", idx)
        ln = text[idx:] if nl_end == -1 else text[idx:nl_end]
        idx = len(text) if nl_end == -1 else nl_end + 1
        if ln.strip() == marker:
            break
    return idx


def strip_hcl_heredocs_and_strings(text: str) -> str:
    """Replace HCL heredoc bodies and quoted string contents with empty literals."""
    out: list[str] = []
    i = 0
    n = len(text)
    while i < n:
        if text[i] == '"':
            out.append('""')
            i += 1
            while i < n:
                if text[i] == "\\" and i + 1 < n:
                    i += 2
                    continue
                if text[i] == '"':
                    i += 1
                    break
                i += 1
            continue
        if text[i] == "<" and i + 1 < n and text[i + 1] == "<":
            end = _skip_heredoc(text, i)
            if end is not None:
                out.append('""\n')
                i = end
                continue
        out.append(text[i])
        i += 1
    return "".join(out)


def extract_hcl_vm_blocks(raw_text: str) -> tuple[list[tuple[str, str]], list[str]]:
    """Extract (label, sanitized_body) VM resource pairs and flag duplicate labels."""
    text = _strip_hcl_comments(raw_text)
    sanitized: list[tuple[str, str]] = []
    seen: set[str] = set()
    dups: list[str] = []
    pos = 0
    while True:
        m = _VM_RESOURCE_RE.search(text, pos)
        if not m:
            break
        label = m.group(1)
        if label in seen:
            dups.append(label)
        seen.add(label)
        depth = 1
        idx = m.end()
        in_str = False
        while idx < len(text) and depth > 0:
            ch = text[idx]
            if in_str:
                if ch == "\\" and idx + 1 < len(text):
                    idx += 2
                    continue
                if ch == '"':
                    in_str = False
            elif ch == '"':
                in_str = True
            elif ch == "<" and idx + 1 < len(text) and text[idx + 1] == "<":
                end = _skip_heredoc(text, idx)
                if end is not None:
                    idx = end
                    continue
            elif ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
            idx += 1
        raw_body = text[m.end() : idx - 1] if depth == 0 else text[m.end() :]
        sanitized.append((label, strip_hcl_heredocs_and_strings(raw_body)))
        pos = idx
    return sanitized, dups


def _iter_tasks(obj: Any) -> list[dict[str, Any]]:
    tasks: list[dict[str, Any]] = []
    if isinstance(obj, list):
        for item in obj:
            tasks.extend(_iter_tasks(item))
    elif isinstance(obj, dict):
        for key in ("pre_tasks", "tasks", "post_tasks", "handlers", "block", "rescue", "always"):
            if key in obj:
                tasks.extend(_iter_tasks(obj[key]))
        if any(k in obj for k in (*_PKG_MODULES, *_SVC_MODULES, *_SHELL_MODULES)):
            tasks.append(obj)
    return tasks


def _parse_kv_args(args: Any) -> dict[str, Any]:
    if isinstance(args, dict):
        return args
    if isinstance(args, str):
        return dict(re.findall(r"([a-zA-Z_]+)\s*=\s*([^\s]+)", args))
    return {}


def _is_truthy(val: Any) -> bool:
    return val is True or (isinstance(val, str) and val.strip().lower() in _TRUTHY_STRS)


def _names_include_tailscale(val: Any) -> bool:
    if isinstance(val, str):
        return "tailscale" in val.lower()
    if isinstance(val, list):
        return any("tailscale" in str(x).lower() for x in val)
    return False


def shell_installs_tailscale(text: str) -> bool:
    return bool(_TS_SHELL_INSTALL_RE.search(strip_shell_comments(text)))


def yaml_installs_tailscale(path: Path) -> list[str]:
    """Detect Tailscale installation, service enablement, or daemon execution in Ansible YAML."""
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, yaml.YAMLError):
        return [f"{path.name}:unparseable_yaml"]
    hits: list[str] = []
    for task in _iter_tasks(data):
        loop_vals = task.get("loop") or task.get("with_items") or task.get("with_list")
        for mod in _PKG_MODULES:
            if mod not in task:
                continue
            args = _parse_kv_args(task[mod])
            state = str(args.get("state", "present")).lower()
            target = args.get("name") or args.get("pkg") or args.get("deb")
            if state != "absent" and (
                _names_include_tailscale(target)
                or (
                    isinstance(target, str)
                    and "item" in target
                    and _names_include_tailscale(loop_vals)
                )
            ):
                hits.append(f"{path.name}:{mod}(state={state})")
        for mod in _SVC_MODULES:
            if mod not in task:
                continue
            args = _parse_kv_args(task[mod])
            if _names_include_tailscale(args.get("name")):
                state = str(args.get("state", "")).lower()
                if state in {"started", "restarted", "reloaded"} or _is_truthy(
                    args.get("enabled")
                ):
                    hits.append(f"{path.name}:{mod}(enabled={args.get('enabled')},state={state})")
        for mod in _SHELL_MODULES:
            if mod not in task:
                continue
            args = task[mod]
            if isinstance(args, str):
                cmd = args
            elif isinstance(args, dict):
                argv = args.get("argv")
                cmd = (
                    " ".join(str(x) for x in argv)
                    if isinstance(argv, list)
                    else str(args.get("cmd") or "")
                )
            else:
                cmd = ""
            if shell_installs_tailscale(cmd):
                hits.append(f"{path.name}:{mod}(tailscale_cmd)")
    return hits


def extract_rustfs_image_tags(cleaned_text: str) -> list[str]:
    """Extract container image tags for RustFS without matching URLs or volume mounts."""
    tags: list[str] = []
    for m in _RUSTFS_IMG_LINE_RE.finditer(cleaned_text):
        tag = m.group(1) or m.group(2)
        if tag and not tag.startswith("/"):
            tags.append(tag)
    return tags


def _is_alert_path(rel_posix: str) -> bool:
    low = rel_posix.lower()
    if low.startswith(("services/homer/", "services/signoz/")):
        return True
    name = Path(low).name
    return any(tok in name for tok in _ALERT_NAME_TOKENS)


def _extract_all_int_kv(
    text: str, keys: tuple[str, ...], rel: str
) -> tuple[dict[str, int], list[str]]:
    found: dict[str, int] = {}
    errors: list[str] = []
    cleaned = strip_shell_comments(text)
    for key in keys:
        pat = re.compile(
            rf"(?:^|[\s{{,]){re.escape(key)}\s*[:=]\s*[\"']?(-?\d+)[\"']?(?=\s|,|}}|$)",
            re.IGNORECASE | re.MULTILINE,
        )
        vals = [int(m.group(1)) for m in pat.finditer(cleaned)]
        if not vals:
            continue
        if len(set(vals)) > 1:
            errors.append(f"{rel}: conflicting duplicate values for {key}: {vals}")
        found[key] = vals[-1]
    return found, errors


def extract_code_and_alert_facts(
    root: Path,
) -> tuple[dict[str, int], dict[str, int], list[str]]:
    """Extract L2 code facts and L3 alert thresholds, failing on conflicts or role leakage."""
    code_facts: dict[str, int] = {}
    code_src: dict[str, str] = {}
    alert_facts: dict[str, int] = {}
    alert_src: dict[str, str] = {}
    errors: list[str] = []
    exts = {".sh", ".yml", ".yaml", ".env", ".json", ".toml", ".py"}
    for sub in ("scripts", "hosts", "services"):
        base = root / sub
        if not base.exists():
            continue
        for p in sorted(base.rglob("*")):
            if not p.is_file() or p.suffix not in exts:
                continue
            try:
                text = p.read_text(encoding="utf-8")
            except UnicodeDecodeError:
                continue
            rel = p.relative_to(root).as_posix()
            c_found, c_errs = _extract_all_int_kv(text, _CODE_KV_KEYS, rel)
            a_found, a_errs = _extract_all_int_kv(text, _ALERT_KV_KEYS, rel)
            errors.extend(c_errs)
            errors.extend(a_errs)
            if _is_alert_path(rel):
                if c_found:
                    errors.append(f"{rel}: code keys inside alert path: {sorted(c_found)}")
                for k, v in a_found.items():
                    if k in alert_facts and alert_facts[k] != v:
                        errors.append(
                            f"conflicting {k}: {alert_src[k]}={alert_facts[k]} vs {rel}={v}"
                        )
                    alert_facts[k] = v
                    alert_src[k] = rel
            else:
                if a_found:
                    errors.append(f"{rel}: alert keys inside code path: {sorted(a_found)}")
                for k, v in c_found.items():
                    if k in code_facts and code_facts[k] != v:
                        errors.append(
                            f"conflicting {k}: {code_src[k]}={code_facts[k]} vs {rel}={v}"
                        )
                    code_facts[k] = v
                    code_src[k] = rel
    return code_facts, alert_facts, errors
