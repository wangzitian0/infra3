"""Stage 1 OSS AST-backed parsers: HCL2, tofu-json, ruamel.yaml, and dotenv."""

from __future__ import annotations

import pickle
import re
from functools import lru_cache
from pathlib import Path
from typing import Any

import hcl2
from ruamel.yaml import YAML
from ruamel.yaml.constructor import DuplicateKeyError
from ruamel.yaml.error import YAMLError

from lib.engine.hygiene import iter_ansible_tasks

_RUSTFS_IMG_LINE_RE = re.compile(
    r"(?:image\s*[:=]\s*[\"']?(?:[\w.:-]+/)*rustfs(?:/rustfs)?:([^\s\"',\]}]+)"
    r"|\brustfs/rustfs:([^\s\"',\]}]+))",
    re.IGNORECASE,
)
_TRUTHY_STRS = frozenset({"true", "yes", "1", "on"})
_PKG_MODULES = frozenset(
    {
        "ansible.builtin.apt",
        "apt",
        "ansible.builtin.package",
        "package",
        "ansible.builtin.dnf",
        "dnf",
        "ansible.builtin.yum",
        "yum",
    }
)
_SVC_MODULES = frozenset(
    {
        "ansible.builtin.service",
        "service",
        "ansible.builtin.systemd",
        "systemd",
        "ansible.builtin.systemd_service",
        "systemd_service",
    }
)


_META_KEYS = frozenset({"__comments__", "__is_block__"})
_MEM_UNIT_MULT = {
    "": 1, "b": 1, "k": 1024, "kb": 1024, "kib": 1024,
    "m": 1024**2, "mb": 1024**2, "mib": 1024**2,
    "g": 1024**3, "gb": 1024**3, "gib": 1024**3,
}
_MEM_SIZE_RE = re.compile(r"^\s*(\d+)\s*([a-zA-Z]*)\s*\Z")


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


@lru_cache(maxsize=256)
def _parse_hcl(text: str) -> bytes:
    """Cache by content, as bytes, so that each caller gets its own copy."""
    return pickle.dumps(hcl2.loads(text))


def load_hcl_file(path: Path) -> dict[str, Any]:
    """Parse an HCL/OpenTofu file via python-hcl2 into a Python AST dict."""
    try:
        data = pickle.loads(_parse_hcl(path.read_text(encoding="utf-8")))
    except Exception as exc:
        raise ValueError(f"{path.name}: HCL parse error: {exc}") from exc
    return data if isinstance(data, dict) else {}


def extract_hcl_resources(
    path: Path,
    resource_types: frozenset[str] | set[str],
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
    providers = [
        str(hcl_unquote(key))
        for pblock in data.get("provider") or ()
        if isinstance(pblock, dict)
        for key in pblock
        if key not in _META_KEYS
    ]
    req_keys = [
        str(hcl_unquote(key))
        for tf_block in data.get("terraform") or ()
        if isinstance(tf_block, dict)
        for rp in tf_block.get("required_providers") or ()
        if isinstance(rp, dict)
        for key in rp
        if key not in _META_KEYS
    ]
    return providers, req_keys, None


def extract_hcl_vm_resources(
    path: Path,
) -> tuple[list[tuple[str, dict[str, Any]]], list[str], str | None]:
    """Return ((label, body_dict) list, duplicate labels, parse_error) for PVE VM resources."""
    rows, dups, err = extract_hcl_resources(path, {"proxmox_virtual_environment_vm"})
    return [(lbl, body) for _, lbl, body in rows], [d.split(".", 1)[-1] for d in dups], err


def extract_tofu_plan_vms(plan_data: dict[str, Any]) -> list[tuple[str, dict[str, Any]]]:
    """Extract proxmox_virtual_environment_vm resources from compiled `tofu show -json` data."""
    root_mod = (
        (plan_data.get("planned_values") or {}).get("root_module")
        or (plan_data.get("values") or {}).get("root_module")
        or {}
    )
    vms: list[tuple[str, dict[str, Any]]] = []

    def _walk_mod(mod: dict[str, Any]) -> None:
        for res in mod.get("resources") or ():
            if isinstance(res, dict) and res.get("type") == "proxmox_virtual_environment_vm":
                label = str(res.get("name") or res.get("address") or "vm")
                vals = res.get("values")
                if isinstance(vals, dict):
                    vms.append((label, vals))
        for child in mod.get("child_modules") or ():
            if isinstance(child, dict):
                _walk_mod(child)

    if isinstance(root_mod, dict):
        _walk_mod(root_mod)
    return vms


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


def _assert_scalar_yaml_keys(obj: Any) -> None:
    if isinstance(obj, dict):
        for k, v in obj.items():
            if not isinstance(k, (str, int, float, bool)) and k is not None:
                raise YAMLError(f"unsupported non-scalar YAML mapping key: {k!r}")
            _assert_scalar_yaml_keys(v)
    elif isinstance(obj, list):
        for item in obj:
            _assert_scalar_yaml_keys(item)


def strict_yaml_load(text: str, rel: str, errs: list[str]) -> Any:
    """Load YAML with ruamel.yaml duplicate-key and non-scalar-key rejection."""
    yml = YAML(typ="safe")
    yml.allow_duplicate_keys = False
    try:
        data = yml.load(text)
    except DuplicateKeyError as exc:
        errs.append(f"{rel}: conflicting duplicate key in YAML: {exc}")
        return {}
    _assert_scalar_yaml_keys(data)
    return data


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
    return hits


def extract_rustfs_image_tags(cleaned_text: str) -> list[str]:
    """Extract container image tags for RustFS without matching URLs or volume mounts."""
    return [
        re.sub(r"@sha256:[0-9a-f]{64}\Z", "", tag)
        for m in _RUSTFS_IMG_LINE_RE.finditer(cleaned_text)
        if (tag := (m.group(1) or m.group(2))) and not tag.startswith("/")
    ]
