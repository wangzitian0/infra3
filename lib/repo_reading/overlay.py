"""Where the host tasks install the overlay on a machine that is not the gateway."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from ruamel.yaml.error import YAMLError

from lib.hygiene import _PKG_MODULES, _SVC_MODULES, iter_ansible_tasks
from lib.strict_yaml import strict_yaml_load

_TRUTHY_STRS = frozenset({"true", "yes", "1", "on"})
_SHELL_MODULES = frozenset(
    {
        "shell",
        "ansible.builtin.shell",
        "command",
        "ansible.builtin.command",
        "raw",
        "ansible.builtin.raw",
    }
)
_TS_SHELL_INSTALL_RE = re.compile(
    r"(?:tailscale\.com/install\.sh|apt(?:-get)?\s+install\b[^\n;&|]*\btailscale\b"
    r"|dpkg\s+(?:-i|--install)\b[^\n;&|]*\btailscale\b"
    r"|\btailscale\s+up\b|\btailscaled\b)",
    re.IGNORECASE,
)
_TS_SHELL_REMOVE_RE = re.compile(
    r"\b(?:purge|remove|uninstall|disable|stop|absent|rm\s+-rf?)\b",
    re.IGNORECASE,
)


def _parse_kv(args: Any) -> dict[str, Any]:
    if isinstance(args, dict):
        return args
    if isinstance(args, str):
        return dict(re.findall(r"([a-zA-Z_]+)\s*=\s*([^\s]+)", args))
    return {}


def _has_ts(val: Any) -> bool:
    if isinstance(val, str):
        return "tailscale" in val.lower()
    return isinstance(val, list) and any("tailscale" in str(x).lower() for x in val)


def _iter_shell_tasks(obj: Any) -> list[dict[str, Any]]:
    tasks: list[dict[str, Any]] = []
    if isinstance(obj, list):
        for item in obj:
            tasks.extend(_iter_shell_tasks(item))
    elif isinstance(obj, dict):
        for key in ("pre_tasks", "tasks", "post_tasks", "handlers", "block", "rescue", "always"):
            if key in obj:
                tasks.extend(_iter_shell_tasks(obj[key]))
        if _SHELL_MODULES & set(obj):
            tasks.append(obj)
    return tasks


def yaml_installs_tailscale(path: Path) -> list[str]:
    errs: list[str] = []
    try:
        data = strict_yaml_load(path.read_text(encoding="utf-8"), path.name, errs)
    except (OSError, UnicodeDecodeError, YAMLError):
        return [f"{path.name}:unparseable_yaml"]
    if errs:
        return [f"{path.name}:duplicate_yaml_key"]
    hits: list[str] = []
    for task in iter_ansible_tasks(data):
        loop = task.get("loop") or task.get("with_items") or task.get("with_list")
        for mod in _PKG_MODULES & set(task):
            args = _parse_kv(task[mod])
            state = str(args.get("state", "present")).lower()
            target = args.get("name") or args.get("pkg") or args.get("deb")
            if state != "absent" and (
                _has_ts(target) or (isinstance(target, str) and "item" in target and _has_ts(loop))
            ):
                hits.append(f"{path.name}:{mod}(state={state})")
        for mod in _SVC_MODULES & set(task):
            args = _parse_kv(task[mod])
            state = str(args.get("state", "")).lower()
            en = args.get("enabled")
            if _has_ts(args.get("name")) and (
                state in {"started", "restarted", "reloaded"}
                or en is True
                or (isinstance(en, str) and en.strip().lower() in _TRUTHY_STRS)
            ):
                hits.append(f"{path.name}:{mod}(enabled={en},state={state})")
    for task in _iter_shell_tasks(data):
        for mod in _SHELL_MODULES & set(task):
            raw_cmd = task[mod]
            cmd_txt = (
                str(raw_cmd.get("cmd") or raw_cmd.get("_raw_params") or "")
                if isinstance(raw_cmd, dict)
                else str(raw_cmd or "")
            )
            if "tailscale" not in cmd_txt.lower():
                continue
            cmd_no_comments = "\n".join(
                ln for ln in cmd_txt.splitlines() if not ln.lstrip().startswith("#")
            )
            for seg in re.split(r"&&|\|\||;|\n", cmd_no_comments):
                if _TS_SHELL_INSTALL_RE.search(seg) and not _TS_SHELL_REMOVE_RE.search(seg):
                    hits.append(f"{path.name}:{mod}(tailscale)")
                    break
    return hits


def extract_non_gw_tailscale_hits(root: Path, gw_names: set[str]) -> list[str]:
    """Check declarative host YAML package/service tasks for Tailscale outside net_gateway."""
    hosts_root = root / "hosts"
    if not hosts_root.is_dir():
        return []
    hits: list[str] = []
    for base in sorted(hosts_root.iterdir()):
        if not base.is_dir() or base.name in gw_names:
            continue
        for p in sorted(base.rglob("*")):
            if p.is_file() and p.suffix in {".yml", ".yaml"}:
                rel = p.relative_to(root).as_posix()
                hits.extend(f"{rel}->{h}" for h in yaml_installs_tailscale(p))
    return hits
