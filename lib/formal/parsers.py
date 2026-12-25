"""Public OSS AST-backed HCL2, Bash, Ansible YAML, dotenv, and config loaders."""

from __future__ import annotations

import io
import json
import re
import shlex
import tomllib
from pathlib import Path
from typing import Any

import bashlex
import hcl2
import yaml
from dotenv.parser import parse_stream

_RUSTFS_IMG_LINE_RE = re.compile(
    r"(?:image\s*[:=]\s*[\"']?(?:[\w.:-]+/)*rustfs(?:/rustfs)?:([^\s\"',\]}]+)"
    r"|\brustfs/rustfs:([^\s\"',\]}]+))",
    re.IGNORECASE,
)
_SHELL_WRAPPERS = frozenset({"sudo", "nohup", "setsid", "env", "exec", "command"})
_TRUTHY_STRS = frozenset({"true", "yes", "1", "on"})
_PKG_MODULES = frozenset({
    "ansible.builtin.apt", "apt", "ansible.builtin.package", "package",
    "ansible.builtin.dnf", "dnf", "ansible.builtin.yum", "yum",
})
_SVC_MODULES = frozenset({
    "ansible.builtin.service", "service", "ansible.builtin.systemd", "systemd",
    "ansible.builtin.systemd_service", "systemd_service",
})
_SHELL_MODULES = frozenset({
    "ansible.builtin.shell", "shell", "ansible.builtin.command", "command",
    "ansible.builtin.raw", "raw", "ansible.builtin.script", "script",
})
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
_MEM_UNIT_MULT = {
    "": 1, "b": 1, "k": 1024, "kb": 1024, "kib": 1024,
    "m": 1024**2, "mb": 1024**2, "mib": 1024**2,
    "g": 1024**3, "gb": 1024**3, "gib": 1024**3,
}
_MEM_SIZE_RE = re.compile(r"^\s*(\d+)\s*([a-zA-Z]*)\s*\Z")
_SHELL_FLAGS_WITH_ARG = frozenset({"-u", "-g", "-C", "-D", "--user", "--group"})
_BASH_FLAGS_WITH_ARG = frozenset({"-o", "+o", "-O", "+O"})
_SHELL_SEP_TOKENS = frozenset({";", "&&", "||", "|", "&", "\n"})
_INT_ASSIGN_RE = re.compile(
    r"(?:^|[\s{,;])([A-Za-z_][A-Za-z0-9_]*)\s*[:=]\s*[\"']?(-?\d+)[\"']?(?=[\s,;}]|$)"
)


def parse_mem_bytes(val: Any) -> int | None:
    """Parse a byte integer or unit-suffixed memory size string (e.g. '512m', '2GiB')."""
    if isinstance(val, int) and not isinstance(val, bool):
        return val
    if not isinstance(val, str) or not (m := _MEM_SIZE_RE.match(val)):
        return None
    mult = _MEM_UNIT_MULT.get(m.group(2).lower())
    return int(m.group(1)) * mult if mult is not None else None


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


def extract_hcl_resources(
    path: Path, resource_types: frozenset[str] | set[str],
) -> tuple[list[tuple[str, str, dict[str, Any]]], list[str], str | None]:
    """Return ((rtype, label, body_dict) list, duplicate labels, parse_error) from HCL2 AST."""
    try:
        data = load_hcl_file(path)
    except ValueError as exc:
        return [], [], str(exc)
    out: list[tuple[str, str, dict[str, Any]]] = []
    seen: set[tuple[str, str]] = set()
    dups: list[str] = []
    for block in data.get("resource") or ():
        if not isinstance(block, dict):
            continue
        for raw_rtype, labels in block.items():
            rtype = str(hcl_unquote(raw_rtype))
            if rtype not in resource_types or not isinstance(labels, dict):
                continue
            for raw_lbl, body in labels.items():
                lbl = str(hcl_unquote(raw_lbl))
                key = (rtype, lbl)
                if key in seen:
                    dups.append(f"{rtype}.{lbl}")
                seen.add(key)
                if isinstance(body, dict):
                    out.append((rtype, lbl, body))
    return out, dups, None


def extract_hcl_providers(path: Path) -> tuple[list[str], list[str], str | None]:
    """Return (provider_block_names, terraform.required_providers_keys, parse_error)."""
    try:
        data = load_hcl_file(path)
    except ValueError as exc:
        return [], [], str(exc)
    providers: list[str] = []
    for pblock in data.get("provider") or ():
        if isinstance(pblock, dict):
            for key in pblock:
                if key not in _META_KEYS:
                    providers.append(str(hcl_unquote(key)))
    req_keys: list[str] = []
    for tf_block in data.get("terraform") or ():
        if not isinstance(tf_block, dict):
            continue
        for rp in tf_block.get("required_providers") or ():
            if isinstance(rp, dict):
                for key in rp:
                    if key not in _META_KEYS:
                        req_keys.append(str(hcl_unquote(key)))
    return providers, req_keys, None


def extract_hcl_vm_resources(
    path: Path,
) -> tuple[list[tuple[str, dict[str, Any]]], list[str], str | None]:
    """Return ((label, body_dict) list, duplicate labels, parse_error) for PVE VM resources."""
    rows, dups, err = extract_hcl_resources(path, {"proxmox_virtual_environment_vm"})
    vms = [(lbl, body) for _, lbl, body in rows]
    return vms, [d.split(".", 1)[-1] for d in dups], err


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


def _strip_unquoted_comment(line: str) -> str:
    in_quote: str | None = None
    escaped = False
    for idx, ch in enumerate(line):
        if escaped:
            escaped = False
            continue
        if ch == "\\" and in_quote != "'":
            escaped = True
            continue
        if in_quote:
            if ch == in_quote:
                in_quote = None
        elif ch in {"'", '"'}:
            in_quote = ch
        elif ch == "#":
            return line[:idx]
    return line


def _recurse_shell_c(words: list[str], out: list[list[str]]) -> None:
    if Path(words[0]).name not in {"bash", "sh", "dash"}:
        return
    i = 1
    while i < len(words):
        tok = words[i]
        if tok in _BASH_FLAGS_WITH_ARG:
            i += 2
            continue
        if tok == "--":
            return
        if (tok.startswith("-") or tok.startswith("+")) and not tok.startswith("--"):
            if tok.startswith("-") and "c" in tok[1:]:
                if i + 1 < len(words):
                    out.extend(iter_shell_commands(words[i + 1]))
                return
            if tok[-1] in {"o", "O"}:
                i += 2
                continue
            i += 1
            continue
        return


def _strip_shell_wrappers(words: list[str]) -> list[str]:
    out = list(words)
    while out:
        head = out[0]
        if head in _SHELL_WRAPPERS:
            out = out[1:]
            while out and out[0].startswith("-"):
                flag = out.pop(0)
                if flag == "--":
                    break
                if head == "command" and ("v" in flag[1:] or "V" in flag[1:]):
                    return []
                if head == "env" and (
                    (flag in {"-S", "--split-string"} and out)
                    or flag.startswith("--split-string=")
                ):
                    raw = out.pop(0) if "=" not in flag else flag.split("=", 1)[1]
                    try:
                        out = [*shlex.split(raw), *out]
                    except ValueError:
                        out = [raw, *out]
                    break
                if flag in _SHELL_FLAGS_WITH_ARG and out:
                    out.pop(0)
            continue
        if "=" in head and not head.startswith("-"):
            out = out[1:]
            continue
        break
    return out


def _collect_bashlex_commands(node: Any, out: list[list[str]]) -> None:
    if node.kind == "command":
        raw_words: list[str] = []
        for p in node.parts:
            if p.kind == "word":
                raw_words.append(p.word)
                for sub in getattr(p, "parts", ()):
                    _collect_bashlex_commands(sub, out)
            else:
                _collect_bashlex_commands(p, out)
        words = _strip_shell_wrappers(raw_words)
        if words:
            _recurse_shell_c(words, out)
            out.append(words)
        return
    for attr in ("parts", "list"):
        for child in getattr(node, attr, None) or ():
            _collect_bashlex_commands(child, out)
    cmd_child = getattr(node, "command", None)
    if cmd_child is not None and not isinstance(cmd_child, str):
        _collect_bashlex_commands(cmd_child, out)


def iter_shell_commands(script_text: str) -> list[list[str]]:
    """Parse shell commands into argv word lists via bashlex (handling compounds/substitutions)."""
    cmds: list[list[str]] = []
    try:
        for ast in bashlex.parse(script_text):
            _collect_bashlex_commands(ast, cmds)
        return cmds
    except Exception:
        for line in script_text.splitlines():
            s = line.strip()
            if not s or s.startswith("#"):
                continue
            try:
                lex = shlex.shlex(s, posix=True, punctuation_chars=";&|")
                lex.whitespace_split = True
                lex.commenters = "#"
                tokens = list(lex)
            except ValueError:
                continue
            chunk: list[str] = []
            for tok in [*tokens, ";"]:
                if tok in _SHELL_SEP_TOKENS or set(tok) <= {";", "&", "|"}:
                    while len(chunk) >= 2 and chunk[0].endswith(")") and "(" not in chunk[0]:
                        chunk = chunk[1:]
                    words = _strip_shell_wrappers(chunk)
                    if words:
                        _recurse_shell_c(words, cmds)
                        cmds.append(words)
                    chunk = []
                else:
                    chunk.append(tok)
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
        if exe == "systemctl":
            non_flags = [a for a in rest if not a.startswith("-")]
            if non_flags and non_flags[0] in {"enable", "start", "restart", "reload"}:
                if any("tailscaled" in a for a in non_flags[1:]):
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


def _walk_nested_kv(obj: Any, out: list[tuple[str, Any]]) -> None:
    if isinstance(obj, dict):
        for k, v in obj.items():
            ku = str(k).upper()
            if ku in (*_CODE_KV_KEYS, *_ALERT_KV_KEYS):
                out.append((ku, v))
            elif isinstance(v, (dict, list)):
                _walk_nested_kv(v, out)
    elif isinstance(obj, list):
        for item in obj:
            if isinstance(item, str) and "=" in item:
                k, v = item.split("=", 1)
                ku = k.strip().upper()
                if ku in (*_CODE_KV_KEYS, *_ALERT_KV_KEYS):
                    out.append((ku, v.strip().strip("\"'")))
            else:
                _walk_nested_kv(item, out)


def _strict_yaml_load(text: str, rel: str, errs: list[str]) -> Any:
    class _DupSafeLoader(yaml.SafeLoader):
        pass

    def _construct_mapping(loader: Any, node: Any, deep: bool = False) -> dict[Any, Any]:
        mapping: dict[Any, Any] = {}
        for k_node, v_node in node.value:
            key = loader.construct_object(k_node, deep=deep)
            try:
                hash(key)
            except TypeError as exc:
                raise yaml.constructor.ConstructorError(
                    "while constructing a mapping", node.start_mark,
                    f"found unhashable key {key!r}", k_node.start_mark,
                ) from exc
            val = loader.construct_object(v_node, deep=deep)
            if key in mapping and mapping[key] != val:
                errs.append(
                    f"{rel}: conflicting duplicate values for {key}: [{mapping[key]}, {val}]"
                )
            mapping[key] = val
        return mapping

    _DupSafeLoader.add_constructor(
        yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, _construct_mapping
    )
    return yaml.load(text, Loader=_DupSafeLoader)


def _extract_dotenv_pairs(text: str, rel: str, errs: list[str]) -> list[tuple[str, Any]]:
    seen: dict[str, str] = {}
    for binding in parse_stream(io.StringIO(text)):
        if binding.error or not binding.key or binding.value is None:
            continue
        ku = binding.key.upper()
        if ku not in (*_CODE_KV_KEYS, *_ALERT_KV_KEYS):
            continue
        val = _strip_unquoted_comment(binding.value).strip()
        if ku in seen and seen[ku] != val:
            errs.append(f"{rel}: conflicting duplicate values for {ku}: [{seen[ku]}, {val}]")
        seen[ku] = val
    return list(seen.items())


def _extract_kv_from_file(
    path: Path, text: str
) -> tuple[dict[str, int], dict[str, int], list[str]]:
    c_out: dict[str, int] = {}
    a_out: dict[str, int] = {}
    errs: list[str] = []
    rel = path.name
    pairs: list[tuple[str, Any]] = []
    if path.suffix in {".yml", ".yaml"}:
        try:
            obj = _strict_yaml_load(text, rel, errs)
        except yaml.YAMLError as exc:
            return c_out, a_out, [f"{rel}: invalid YAML: {exc}"]
        _walk_nested_kv(obj, pairs)
    elif path.suffix == ".json":
        def _json_pairs(items: list[tuple[str, Any]]) -> dict[Any, Any]:
            d: dict[Any, Any] = {}
            for k, v in items:
                if k in d and d[k] != v:
                    errs.append(f"{rel}: conflicting duplicate values for {k}: [{d[k]}, {v}]")
                d[k] = v
            return d

        try:
            obj = json.loads(text, object_pairs_hook=_json_pairs)
        except json.JSONDecodeError as exc:
            return c_out, a_out, [f"{rel}: invalid JSON: {exc}"]
        _walk_nested_kv(obj, pairs)
    elif path.suffix == ".toml":
        try:
            _walk_nested_kv(tomllib.loads(text), pairs)
        except tomllib.TOMLDecodeError as exc:
            return c_out, a_out, [f"{rel}: invalid TOML: {exc}"]
    elif path.suffix == ".env" or path.name == ".env":
        pairs.extend(_extract_dotenv_pairs(text, rel, errs))
    else:
        for line in text.splitlines():
            s = line.strip()
            if not s or s.startswith("#"):
                continue
            for m in _INT_ASSIGN_RE.finditer(_strip_unquoted_comment(line)):
                ku = m.group(1).upper()
                if ku in (*_CODE_KV_KEYS, *_ALERT_KV_KEYS):
                    pairs.append((ku, m.group(2)))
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
            if not p.is_file() or (p.suffix not in exts and p.name != ".env"):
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
