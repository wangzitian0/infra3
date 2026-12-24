"""AST-backed HCL2, Bash, Ansible YAML, and L2/L3 config loaders for Gate B checks."""

from __future__ import annotations

import json
import re
import shlex
from pathlib import Path
from typing import Any

import bashlex
import hcl2
import yaml

_RUSTFS_IMG_LINE_RE = re.compile(
    r"(?:image\s*[:=]\s*[\"']?(?:[\w.:-]+/)*rustfs(?:/rustfs)?:([^\s\"',\]}]+)"
    r"|\brustfs/rustfs:([^\s\"',\]}]+))",
    re.IGNORECASE,
)
_SHELL_WRAPPERS = frozenset({"sudo", "nohup", "setsid", "env", "exec"})
_TRUTHY_STRS = frozenset({"true", "yes", "1", "on"})
_PKG_MODULES = frozenset(
    {"ansible.builtin.apt", "apt", "ansible.builtin.package", "package",
     "ansible.builtin.dnf", "dnf", "ansible.builtin.yum", "yum"}
)
_SVC_MODULES = frozenset(
    {"ansible.builtin.service", "service", "ansible.builtin.systemd", "systemd",
     "ansible.builtin.systemd_service", "systemd_service"}
)
_SHELL_MODULES = frozenset(
    {"ansible.builtin.shell", "shell", "ansible.builtin.command", "command",
     "ansible.builtin.raw", "raw", "ansible.builtin.script", "script"}
)
_CODE_KV_KEYS = (
    "STORAGE_HALT_PCT", "MAX_DAILY_INGEST_GROWTH_PCT", "PROD_BACKUP_INTERVAL_HOURS",
    "PROD_BACKUP_MAX_RUN_HOURS", "NONPROD_BACKUP_INTERVAL_HOURS", "NONPROD_BACKUP_MAX_RUN_HOURS",
    "AUTO_INTEGRITY_VERIFY_HOURS", "RETRY_BREAKER_LIMIT", "EGRESS_RECALL_DELAY_SEC",
)
_ALERT_KV_KEYS = (
    "STORAGE_WARN_PCT", "OPERATOR_REACTION_DAYS", "DAILY_BACKUP_STALE_ALERT_HOURS",
    "WEEKLY_BACKUP_STALE_ALERT_HOURS", "ERROR_PAGE_THRESHOLD", "WORM_RETENTION_DAYS",
)
_ALERT_NAME_TOKENS = ("alert", "watchdog", "monitor")
_META_KEYS = frozenset({"__comments__", "__is_block__"})


def hcl_unquote(val: Any) -> Any:
    """Strip one pair of surrounding quotes produced by python-hcl2 v8 strings/labels."""
    if isinstance(val, str) and len(val) >= 2 and val[0] == '"' and val[-1] == '"':
        return val[1:-1]
    return val


def load_hcl_file(path: Path) -> dict[str, Any]:
    """Parse an HCL/OpenTofu file via python-hcl2 into a Python AST dict."""
    try:
        with path.open(encoding="utf-8") as fh:
            data = hcl2.load(fh)
    except Exception as exc:
        raise ValueError(f"{path.name}: HCL parse error: {exc}") from exc
    return data if isinstance(data, dict) else {}


def extract_hcl_vm_resources(
    path: Path,
) -> tuple[list[tuple[str, dict[str, Any]]], list[str], str | None]:
    """Return ((label, body_dict) list, duplicate labels, parse_error) for PVE VM resources."""
    try:
        data = load_hcl_file(path)
    except ValueError as exc:
        return [], [], str(exc)
    vms: list[tuple[str, dict[str, Any]]] = []
    seen: set[str] = set()
    dups: list[str] = []
    for block in data.get("resource") or ():
        if not isinstance(block, dict):
            continue
        for rtype, labels in block.items():
            if (
                hcl_unquote(rtype) != "proxmox_virtual_environment_vm"
                or not isinstance(labels, dict)
            ):
                continue
            for raw_lbl, body in labels.items():
                lbl = str(hcl_unquote(raw_lbl))
                if lbl in seen:
                    dups.append(lbl)
                seen.add(lbl)
                if isinstance(body, dict):
                    vms.append((lbl, body))
    return vms, dups, None


def extract_hcl_disks(vm_body: dict[str, Any]) -> list[dict[str, Any]]:
    """Collect static disk {} and dynamic 'disk' { content {} } blocks from a VM AST."""
    disks = [d for d in (vm_body.get("disk") or ()) if isinstance(d, dict)]
    for dyn in vm_body.get("dynamic") or ():
        if not isinstance(dyn, dict):
            continue
        for k, v in dyn.items():
            if hcl_unquote(k) == "disk" and isinstance(v, dict):
                disks.extend(d for d in (v.get("content") or ()) if isinstance(d, dict))
    return disks


def walk_hcl_tokens(obj: Any) -> list[str]:
    """Walk all non-comment string keys and scalar values in a parsed HCL2 AST."""
    out: list[str] = []
    if isinstance(obj, dict):
        for k, v in obj.items():
            if k in _META_KEYS:
                continue
            out.append(str(hcl_unquote(k)))
            out.extend(walk_hcl_tokens(v))
    elif isinstance(obj, list):
        for item in obj:
            out.extend(walk_hcl_tokens(item))
    elif isinstance(obj, str):
        out.append(str(hcl_unquote(obj)))
    return out


def _collect_bashlex_commands(node: Any, out: list[list[str]]) -> None:
    if node.kind == "command":
        words = [p.word for p in node.parts if p.kind == "word"]
        while words and (
            ("=" in words[0] and not words[0].startswith("-")) or words[0] in _SHELL_WRAPPERS
        ):
            if words[0] == "env":
                words = words[1:]
                continue
            words = words[1:]
        if words:
            if Path(words[0]).name in {"bash", "sh", "dash"} and "-c" in words[1:3]:
                idx = words.index("-c") + 1
                if idx < len(words):
                    out.extend(iter_shell_commands(words[idx]))
            out.append(words)
        return
    for child in getattr(node, "parts", ()):
        _collect_bashlex_commands(child, out)


def iter_shell_commands(script_text: str) -> list[list[str]]:
    """Parse shell commands into argv word lists via bashlex (ignoring comments)."""
    cmds: list[list[str]] = []
    try:
        for ast in bashlex.parse(script_text):
            _collect_bashlex_commands(ast, cmds)
        return cmds
    except Exception:
        # Fallback for bash constructs unsupported by bashlex (e.g. case..esac/heredocs).
        for line in script_text.splitlines():
            s = line.strip()
            if not s or s.startswith("#"):
                continue
            try:
                toks = shlex.split(s, comments=True)
            except ValueError:
                continue
            while toks and (
                toks[0] in _SHELL_WRAPPERS
                or ("=" in toks[0] and not toks[0].startswith("-"))
            ):
                toks = toks[1:]
            if toks:
                cmds.append(toks)
        return cmds


def shell_installs_tailscale(script_text: str) -> bool:
    """Detect Tailscale installation, enablement, or daemon execution via shell AST."""
    for argv in iter_shell_commands(script_text):
        exe = Path(argv[0]).name.lower()
        rest = [a.lower() for a in argv[1:]]
        if exe in {"apt", "apt-get", "dnf", "yum"} and "install" in rest:
            if any("tailscale" in a for a in rest[rest.index("install") + 1 :]):
                return True
        if exe in {"curl", "wget"} and any("tailscale.com/install.sh" in a for a in rest):
            return True
        if exe == "systemctl" and rest and rest[0] in {"enable", "start", "restart", "reload"}:
            if any("tailscaled" in a for a in rest[1:]):
                return True
        if exe == "service" and len(rest) >= 2 and "tailscaled" in rest[0]:
            if rest[1] in {"start", "restart", "reload"}:
                return True
        if exe == "dpkg" and ("-i" in rest or "--install" in rest):
            if any("tailscale" in a for a in rest):
                return True
        if exe == "tailscale" and rest and rest[0] in {"up", "login"}:
            return True
        if exe == "tailscaled":
            return True
    return False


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


def yaml_installs_tailscale(path: Path) -> list[str]:
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, yaml.YAMLError):
        return [f"{path.name}:unparseable_yaml"]
    hits: list[str] = []
    for task in _iter_tasks(data):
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
        for mod in _SHELL_MODULES & set(task):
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
    return [
        tag for m in _RUSTFS_IMG_LINE_RE.finditer(cleaned_text)
        if (tag := (m.group(1) or m.group(2))) and not tag.startswith("/")
    ]


def _is_alert_path(rel_posix: str) -> bool:
    low = rel_posix.lower()
    return low.startswith(("services/homer/", "services/signoz/")) or any(
        tok in Path(low).name for tok in _ALERT_NAME_TOKENS
    )


def _extract_kv_from_file(
    path: Path, text: str
) -> tuple[dict[str, int], dict[str, int], list[str]]:
    c_out: dict[str, int] = {}
    a_out: dict[str, int] = {}
    errs: list[str] = []
    rel = path.name
    pairs: list[tuple[str, Any]] = []
    if path.suffix in {".yml", ".yaml", ".json"}:
        try:
            obj = json.loads(text) if path.suffix == ".json" else yaml.safe_load(text)
        except Exception:
            obj = None
        if isinstance(obj, dict):
            pairs = [(str(k).upper(), v) for k, v in obj.items()]
    else:
        for line in text.splitlines():
            try:
                toks = shlex.split(line, comments=True)
            except ValueError:
                continue
            for tok in toks:
                if "=" in tok:
                    k, v = tok.split("=", 1)
                    if k.upper() in (*_CODE_KV_KEYS, *_ALERT_KV_KEYS):
                        pairs.append((k.upper(), v))
    for k, raw in pairs:
        try:
            val = int(raw) if not isinstance(raw, bool) else None
        except (TypeError, ValueError):
            continue
        if val is None:
            continue
        bucket = c_out if k in _CODE_KV_KEYS else a_out if k in _ALERT_KV_KEYS else None
        if bucket is None:
            continue
        if k in bucket and bucket[k] != val:
            errs.append(f"{rel}: conflicting duplicate values for {k}: [{bucket[k]}, {val}]")
        bucket[k] = val
    return c_out, a_out, errs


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
            cf, af, ferrs = _extract_kv_from_file(p, text)
            errors.extend(ferrs)
            if _is_alert_path(rel):
                if cf:
                    errors.append(f"{rel}: code keys inside alert path: {sorted(cf)}")
                for k, v in af.items():
                    if k in alert_facts and alert_facts[k] != v:
                        errors.append(
                            f"conflicting {k}: {alert_src[k]}={alert_facts[k]} vs {rel}={v}"
                        )
                    alert_facts[k], alert_src[k] = v, rel
            else:
                if af:
                    errors.append(f"{rel}: alert keys inside code path: {sorted(af)}")
                for k, v in cf.items():
                    if k in code_facts and code_facts[k] != v:
                        errors.append(
                            f"conflicting {k}: {code_src[k]}={code_facts[k]} vs {rel}={v}"
                        )
                    code_facts[k], code_src[k] = v, rel
    return code_facts, alert_facts, errors
