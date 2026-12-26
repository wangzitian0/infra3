"""Stage 1 artifact extractors over Git, OpenTofu HCL/JSON, Compose, Ansible, and scripts."""

from __future__ import annotations

import hashlib
import io
import json
import os
import re
import subprocess
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Any

import hcl2
from dotenv import dotenv_values

from lib.engine.hygiene import (
    _COPY_MODULES,
    _SVC_MODULES,
    iter_ansible_tasks,
    validate_public_hygiene,
)
from lib.engine.priors import version_in_capability_interval
from lib.formal.parsers import (
    extract_hcl_disks,
    extract_hcl_providers,
    extract_hcl_resources,
    extract_hcl_vm_resources,
    extract_rustfs_image_tags,
    extract_tofu_plan_vms,
    hcl_unquote,
    load_hcl_file,
    parse_mem_bytes,
    strict_yaml_load,
    walk_hcl_tokens,
    yaml_installs_tailscale,
)
from lib.ssot import FACTS_PATH, OUT_OF_POOL_HOSTS, REPO_ROOT, load_facts

SCAN_TEXT_SUFFIXES = frozenset({".yml", ".yaml", ".tf", ".py", ".sh"})
_DB_IMAGE_TOKENS = (
    "postgres",
    "pgvector",
    "timescale",
    "clickhouse",
    "redis",
    "valkey",
    "mysql",
    "mariadb",
)
_HCL_FORBIDDEN_TOKENS = (*sorted(OUT_OF_POOL_HOSTS), "Sys.Modify", "Perm.Modify")
_ACCESS_RESOURCE_TYPES = frozenset(
    {
        "cloudflare_zero_trust_access_application",
        "cloudflare_access_application",
        "cloudflare_zero_trust_access_policy",
        "cloudflare_access_policy",
    }
)
_PVE_VNC_REGEX = "^/api2/json/nodes/[^/]+/(qemu|lxc)/[0-9]+/vncwebsocket$"
_ACCESS_PATH_KEYS = ("path", "domain", "destinations", "self_hosted_domains")
SDK_REQUIRED_ENV_TOKENS = (
    "DATABASE_URL",
    "REDIS_URL",
    "S3_ENDPOINT",
    "OTEL_EXPORTER_OTLP_ENDPOINT",
    "OPENPANEL_API_URL",
    "LLM_API_KEY",
    "PORT",
    "ENVIRONMENT",
    "SERVICE_VERSION",
    "GIT_COMMIT_SHA",
    "IMAGE_DIGEST",
    "CONFIGURATION_SHA256",
    "RELEASE_ID",
    "INFRA_SERVICE_ID",
)
_AUTHENTIK_RE = re.compile(r"authentik", re.IGNORECASE)


def iter_repo_text_files(
    root: Path,
    subdirs: tuple[str, ...],
    *,
    suffixes: frozenset[str] | None = None,
    extra_files: tuple[str, ...] = (),
) -> list[tuple[str, str]]:
    """Return sorted (rel_posix, utf8_text) pairs under subdirs/extra_files, skipping binaries."""
    paths: list[Path] = []
    for sub in subdirs:
        base = root / sub
        if not base.exists():
            continue
        for p in sorted(base.rglob("*")):
            if p.is_file() and (suffixes is None or p.suffix.lower() in suffixes):
                paths.append(p)
    for rel_extra in extra_files:
        p = root / rel_extra
        if p.is_file():
            paths.append(p)
    out: list[tuple[str, str]] = []
    for p in paths:
        try:
            text = p.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError):
            continue
        out.append((p.relative_to(root).as_posix(), text))
    return out


def parse_codeowners(path: Path) -> tuple[dict[str, tuple[str, ...]], list[str]]:
    """Return (path->owners mapping, sorted duplicate paths) from CODEOWNERS."""
    if not path.is_file():
        return {}, []
    mapping: dict[str, tuple[str, ...]] = {}
    dups: set[str] = set()
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split()
        key = parts[0]
        if key in mapping:
            dups.add(key)
        mapping[key] = tuple(parts[1:])
    return mapping, sorted(dups)


def _scan_bad_discard(obj: Any) -> bool:
    if isinstance(obj, dict):
        if "discard" in obj and str(hcl_unquote(obj["discard"])).lower() in {
            "ignore",
            "off",
            "false",
        }:
            return True
        return any(_scan_bad_discard(v) for k, v in obj.items() if k != "__comments__")
    return isinstance(obj, list) and any(_scan_bad_discard(x) for x in obj)


STATEFUL_PROTECTED_RESOURCE_TYPES = frozenset(
    {
        "cloudflare_workers_kv_namespace",
        "vault_mount",
        "vault_auth_backend",
    }
)
STATELESS_RESOURCE_TYPES = frozenset(
    {
        "cloudflare_dns_record",
        "cloudflare_workers_cron_trigger",
        "cloudflare_workers_script",
        "cloudflare_workers_script_subdomain",
        "cloudflare_zero_trust_access_application",
        "cloudflare_zero_trust_access_service_token",
        "cloudflare_zero_trust_tunnel_cloudflared",
        "cloudflare_zero_trust_tunnel_cloudflared_config",
        "proxmox_virtual_environment_firewall_ipset",
        "proxmox_virtual_environment_firewall_options",
        "proxmox_virtual_environment_firewall_rules",
        "vault_approle_auth_backend_role",
        "vault_policy",
    }
)


def _has_prevent_destroy(body: dict[str, Any]) -> bool:
    lc = body.get("lifecycle") or ()
    pd_vals = [b.get("prevent_destroy") for b in lc if isinstance(b, dict)]
    return bool(pd_vals) and all(v is True for v in pd_vals)


def extract_stack_deletion_protection_errors(root: Path) -> list[str]:
    """Verify every stack resource is classified and stateful mounts enforce prevent_destroy."""
    stacks_dir = root / "stacks"
    if not stacks_dir.is_dir():
        return []
    errs: list[str] = []
    for tf in sorted(stacks_dir.rglob("*.tf")):
        rel = tf.relative_to(root).as_posix()
        try:
            ast = load_hcl_file(tf)
        except ValueError as exc:
            errs.append(f"{rel}:{exc}")
            continue
        for block in ast.get("resource") or ():
            if not isinstance(block, dict):
                continue
            for raw_rt, entries in block.items():
                if raw_rt.startswith("__") or not isinstance(entries, dict):
                    continue
                rt = str(hcl_unquote(raw_rt))
                for raw_lbl, body in entries.items():
                    if raw_lbl.startswith("__") or not isinstance(body, dict):
                        continue
                    lbl = str(hcl_unquote(raw_lbl))
                    if rt == "proxmox_virtual_environment_vm":
                        # Checked in extract_foundation_facts (disposable VMs stay rebuildable).
                        continue
                    if rt in STATEFUL_PROTECTED_RESOURCE_TYPES:
                        if not _has_prevent_destroy(body):
                            errs.append(f"{rel}:{rt}.{lbl}:missing_prevent_destroy")
                    elif rt not in STATELESS_RESOURCE_TYPES:
                        errs.append(f"{rel}:{rt}.{lbl}:unclassified_resource_type")
    return errs


def extract_foundation_facts(
    root: Path, *, tofu_plan_json: dict[str, Any] | None = None
) -> dict[str, Any]:
    """Extract host-ref, on_boot, protection/prevent_destroy, and disk discard facts."""
    fdir = root / "stacks" / "00-foundation"
    tf_files = sorted(fdir.rglob("*.tf")) if fdir.is_dir() else []
    if tofu_plan_json is not None:
        vms = extract_tofu_plan_vms(tofu_plan_json)
        bad_discard = [
            f"plan:{lbl}:discard={d.get('discard')!r}"
            for lbl, body in vms
            for d in (body.get("disk") or ())
            if isinstance(d, dict) and str(d.get("discard", "")).lower() not in {"on", "true"}
        ]
        bad_onboot = [
            f"plan:{lbl}:invalid_on_boot" for lbl, body in vms if body.get("on_boot") is not True
        ]
        bad_locks = [
            f"plan:{lbl}:invalid_protection"
            for lbl, body in vms
            if lbl != "disposable" and body.get("protection") is not True
        ]
        return {
            "present": True,
            "bad_refs": [],
            "bad_discard": bad_discard,
            "bad_onboot": bad_onboot if vms else ["no proxmox_virtual_environment_vm resource"],
            "bad_locks": bad_locks if any(lbl != "disposable" for lbl, _ in vms) else [],
        }
    if not tf_files:
        return {
            "present": False,
            "bad_refs": [],
            "bad_discard": [],
            "bad_onboot": [],
            "bad_locks": [],
        }
    bad_refs: list[str] = []
    bad_discard: list[str] = []
    bad_onboot: list[str] = []
    bad_locks: list[str] = []
    found_vm = False
    found_persistent = False
    for tf in tf_files:
        rel = tf.relative_to(root).as_posix()
        try:
            ast = load_hcl_file(tf)
        except ValueError as exc:
            bad_refs.append(f"{rel}:{exc}")
            bad_discard.append(f"{rel}:{exc}")
            bad_onboot.append(f"{tf.name}:{exc}")
            bad_locks.append(f"{tf.name}:{exc}")
            continue
        tok_text = "\n".join(walk_hcl_tokens(ast))
        hits = [t for t in _HCL_FORBIDDEN_TOKENS if re.search(rf"\b{re.escape(t)}\b", tok_text)]
        if hits:
            bad_refs.append(f"{rel}:{hits}")
        vms, dups, perr = extract_hcl_vm_resources(tf)
        if perr or dups:
            msg = f"{rel}:{perr or f'duplicate_vm_labels:{dups}'}"
            bad_discard.append(msg)
            bad_onboot.append(msg)
            bad_locks.append(msg)
            continue
        for lbl, body in vms:
            found_vm = True
            for d in extract_hcl_disks(body):
                disc = str(hcl_unquote(d.get("discard", ""))).lower()
                if disc not in {"on", "true"}:
                    bad_discard.append(f"{rel}:{lbl}:discard={disc!r}")
                    break
            if body.get("on_boot") is not True:
                bad_onboot.append(f"{tf.name}:{lbl}:invalid_on_boot")
            if lbl != "disposable":
                found_persistent = True
                if body.get("protection") is not True:
                    bad_locks.append(f"{tf.name}:{lbl}:invalid_protection")
                lc = body.get("lifecycle") or ()
                pd_vals = [b.get("prevent_destroy") for b in lc if isinstance(b, dict)]
                if not pd_vals or any(v is not True for v in pd_vals):
                    bad_locks.append(f"{tf.name}:{lbl}:invalid_prevent_destroy")
            elif str(hcl_unquote(body.get("for_each") or "")).strip() not in {
                "local.disposable_vms",
                "${local.disposable_vms}",
            }:
                bad_locks.append(f"{tf.name}:{lbl}:for_each_not_disposable_vms")
        fw_rows, fw_dups, _fe = extract_hcl_resources(
            tf,
            frozenset(
                {
                    "proxmox_virtual_environment_firewall_options",
                    "proxmox_virtual_environment_firewall_ipset",
                    "proxmox_virtual_environment_firewall_rules",
                }
            ),
        )
        if fw_dups:
            bad_refs.append(f"{rel}:duplicate_firewall_labels({fw_dups})")
        for rt, flbl, fbody in fw_rows:
            if fbody.get("vm_id") is None and fbody.get("container_id") is None:
                bad_refs.append(f"{rel}:{rt}.{flbl}:node_level_firewall")
        if _scan_bad_discard(ast):
            bad_discard.append(f"{rel}:discard_off")
    if not found_vm:
        bad_onboot.append("no proxmox_virtual_environment_vm resource found")
    if not found_persistent:
        bad_locks.append("missing persistent proxmox_virtual_environment_vm resource")
    bad_locks.extend(extract_stack_deletion_protection_errors(root))
    return {
        "present": True,
        "bad_refs": bad_refs,
        "bad_discard": bad_discard,
        "bad_onboot": bad_onboot,
        "bad_locks": bad_locks,
    }


def _has_dangerous_access_selector(inc: list[Any]) -> bool:
    for item in inc:
        if isinstance(item, dict):
            ev = item.get("everyone")
            if ev is not None and ev is not False:
                return True
            av = item.get("any_valid_service_token")
            if av is not None and av is not False:
                return True
    toks = walk_hcl_tokens(inc)
    return "0.0.0.0/0" in toks or "::/0" in toks


def _unpack_hcl_obj_list(val: Any, *, allow_hcl_expr: bool) -> list[dict[str, Any]] | None:
    if val is None:
        return []
    if isinstance(val, list):
        return val if all(isinstance(x, dict) for x in val) else None
    if isinstance(val, dict):
        return [val]
    if not (allow_hcl_expr and isinstance(val, str)):
        return None
    s = val.strip()
    if not s:
        return []
    if s.startswith("${") and s.endswith("}"):
        s = s[2:-1].strip()
    out: list[dict[str, Any]] = []
    residual_parts: list[str] = []
    depth_sq = 0
    depth_cu = 0
    in_str = False
    esc = False
    start: int | None = None
    last_end = 0
    found_lit = False
    for i, ch in enumerate(s):
        if in_str:
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == '"':
                in_str = False
            continue
        if ch == '"':
            in_str = True
        elif ch == "{":
            depth_cu += 1
        elif ch == "}":
            depth_cu -= 1
        elif ch == "[" and depth_cu == 0:
            if depth_sq == 0:
                start = i
                residual_parts.append(s[last_end:i])
            depth_sq += 1
        elif ch == "]" and depth_cu == 0:
            depth_sq -= 1
            if depth_sq == 0 and start is not None:
                found_lit = True
                try:
                    parsed = hcl2.loads("items = " + s[start : i + 1]).get("items")
                except Exception:
                    return None
                if not isinstance(parsed, list) or not all(isinstance(x, dict) for x in parsed):
                    return None
                out.extend(parsed)
                residual_parts.append("__LIT__")
                last_end = i + 1
                start = None
    if depth_sq != 0 or depth_cu != 0 or in_str or not found_lit:
        return None
    residual_parts.append(s[last_end:])
    residual = "".join(residual_parts)
    # Fail closed if any non-literal list operand remains (e.g. var.extra_policies / local.x).
    prev = None
    while prev != residual:
        prev = residual
        residual = re.sub(
            r"(?:\([^()]*\)|[^,()?:\s][^,()?:]*)\s*\?\s*__LIT__\s*:\s*__LIT__",
            "__LIT__",
            residual,
        )
        residual = re.sub(
            r"\bconcat\s*\(\s*(?:__LIT__\s*,\s*)*__LIT__\s*,?\s*\)",
            "__LIT__",
            residual,
        )
    if residual.strip() != "__LIT__":
        return None
    return out


def validate_access_policies(
    addr: str,
    *,
    is_standalone_policy: bool,
    app_targets: list[str],
    raw_policies: Any,
    allow_hcl_expr: bool = False,
) -> list[str]:
    """Validate Access policies per-policy without resource-level has_vnc masking."""
    errs: list[str] = []
    pols = (
        [raw_policies]
        if (is_standalone_policy and isinstance(raw_policies, dict))
        else _unpack_hcl_obj_list(raw_policies, allow_hcl_expr=allow_hcl_expr)
    )
    if pols is None or not pols:
        return [f"{addr}:missing_or_invalid_access_policies"]
    all_targets_vnc = (
        bool(app_targets)
        and all(t.endswith(_PVE_VNC_REGEX) for t in app_targets)
        and not is_standalone_policy
    )
    for pol in pols:
        dec = str(hcl_unquote(pol.get("decision") or "")).lower()
        inc = _unpack_hcl_obj_list(pol.get("include"), allow_hcl_expr=allow_hcl_expr)
        if inc is None:
            errs.append(f"{addr}:invalid_access_include")
            continue
        dangerous = _has_dangerous_access_selector(inc)
        if dec == "bypass":
            if not all_targets_vnc:
                errs.append(f"{addr}:unrestricted_bypass")
        elif dec in {"non_identity", "service_auth"}:
            ok_st = bool(inc) and not dangerous and all(
                isinstance(it, dict) and it.get("service_token") not in (None, False)
                for it in inc
            )
            if not ok_st:
                errs.append(f"{addr}:non_identity_without_service_token")
        elif dec == "allow":
            ok_allow = bool(inc) and not dangerous and all(
                isinstance(it, dict) and bool(it) for it in inc
            )
            if not ok_allow:
                errs.append(f"{addr}:unauthenticated_allow_policy")
        else:
            errs.append(f"{addr}:unknown_access_decision({dec})")
    return errs


def _extract_access_targets(body: dict[str, Any]) -> list[str]:
    targets: list[str] = []
    for k in _ACCESS_PATH_KEYS:
        val = body.get(k)
        if isinstance(val, str):
            targets.append(str(hcl_unquote(val)))
        elif isinstance(val, list):
            for item in val:
                if isinstance(item, str):
                    targets.append(str(hcl_unquote(item)))
                elif (
                    isinstance(item, dict)
                    and isinstance(item.get("uri"), str)
                    and item["uri"].strip()
                    and not (set(item) - {"type", "uri"})
                ):
                    targets.append(str(hcl_unquote(item["uri"])))
                else:
                    targets.append("<non_uri_destination>")
    return targets


def extract_access_facts(root: Path) -> tuple[int, list[str]]:
    tf_files = sorted((root / "stacks").rglob("*.tf")) if (root / "stacks").is_dir() else []
    bad: list[str] = []
    base_count = 0
    for tf in tf_files:
        rel = tf.relative_to(root).as_posix()
        rows, dups, perr = extract_hcl_resources(tf, _ACCESS_RESOURCE_TYPES)
        if perr or dups:
            bad.append(f"{rel}:{perr or dups}")
            continue
        if not rows:
            continue
        if "10-base/" in rel:
            base_count += len(rows)
        for rt, lbl, body in rows:
            standalone = rt.endswith("_policy")
            bad.extend(
                validate_access_policies(
                    f"{rel}:{rt}.{lbl}",
                    is_standalone_policy=standalone,
                    app_targets=[] if standalone else _extract_access_targets(body),
                    raw_policies=body if standalone else body.get("policies"),
                    allow_hcl_expr=True,
                )
            )
    return base_count, bad


def _has_dokploy_ast(tf_path: Path) -> tuple[bool, str | None]:
    providers, req_keys, perr = extract_hcl_providers(tf_path)
    if perr:
        return False, perr
    if any(p.lower() == "dokploy" for p in (*providers, *req_keys)):
        return True, None
    data = load_hcl_file(tf_path)
    for sec in ("resource", "data"):
        for blk in data.get(sec) or ():
            if isinstance(blk, dict) and any(
                str(hcl_unquote(k)).lower().startswith("dokploy_") for k in blk
            ):
                return True, None
    return False, None


def extract_module_stack_facts(root: Path) -> dict[str, Any]:
    mod_dir = root / "modules" / "stack"
    mod_tfs = sorted(mod_dir.rglob("*.tf")) if mod_dir.is_dir() else []
    all_tfs = [
        p
        for d in ("stacks", "modules")
        if (root / d).is_dir()
        for p in sorted((root / d).rglob("*.tf"))
        if p.is_file()
    ]
    leaks: list[str] = []
    for tf in all_tfs:
        rel = tf.relative_to(root).as_posix()
        if rel.startswith("modules/stack/"):
            continue
        found, perr = _has_dokploy_ast(tf)
        if perr or found:
            leaks.append(f"{rel}:{perr}" if perr else rel)
    if not mod_tfs:
        return {
            "present": False,
            "leaks": leaks,
            "mod_ok": False,
            "mod_err": "",
            "sdk_missing": [],
            "sdk_errs": [],
            "cfg_ok": False,
        }
    mod_errs = [p for tf in mod_tfs if (p := _has_dokploy_ast(tf)[1])]
    mod_ok = not mod_errs and any(_has_dokploy_ast(tf)[0] for tf in mod_tfs)
    tokens: list[str] = []
    merged_locals: dict[str, Any] = {}
    parse_errs: list[str] = []
    for tf in mod_tfs:
        try:
            ast = load_hcl_file(tf)
        except ValueError as exc:
            parse_errs.append(str(exc))
            continue
        for loc_blk in ast.get("locals") or ():
            if isinstance(loc_blk, dict):
                merged_locals.update(loc_blk)
        tokens.extend(walk_hcl_tokens(ast))
    env_tok_text = "\n".join(
        walk_hcl_tokens(merged_locals["rendered_env"])
        if "rendered_env" in merged_locals
        else tokens
    )
    missing = [
        t for t in SDK_REQUIRED_ENV_TOKENS if not re.search(rf"\b{re.escape(t)}\b", env_tok_text)
    ]
    if "rendered_compose" in merged_locals:
        compose_tok_text = "\n".join(walk_hcl_tokens(merged_locals["rendered_compose"]))
        cfg_ok = not parse_errs and "configs" in compose_tok_text and "$$" in compose_tok_text
    else:
        tok_text = "\n".join(tokens)
        cfg_ok = not parse_errs and "configs" in tok_text and "$$" in tok_text
    return {
        "present": True,
        "leaks": leaks,
        "mod_ok": mod_ok,
        "mod_err": str(mod_errs or ("missing provider" if not mod_ok else "")),
        "sdk_missing": missing,
        "sdk_errs": parse_errs,
        "cfg_ok": cfg_ok,
    }


def extract_compose_db_swap_errors(root: Path) -> tuple[bool, list[str]]:
    sdir = root / "services"
    if not sdir.is_dir():
        return False, []
    files = sorted(list(sdir.rglob("compose.yaml")) + list(sdir.rglob("compose.yml")))
    if not files:
        return False, []
    bad: list[str] = []
    for cf in files:
        errs: list[str] = []
        try:
            data = strict_yaml_load(cf.read_text(encoding="utf-8"), cf.name, errs)
        except Exception as exc:
            bad.append(f"{cf.name}: invalid YAML: {exc}")
            continue
        if errs:
            bad.extend(errs)
            continue
        for svc_name, svc in ((data or {}).get("services") or {}).items():
            if not isinstance(svc, dict):
                continue
            image = str(svc.get("image") or "").lower()
            if any(tok in image for tok in _DB_IMAGE_TOKENS):
                mem = parse_mem_bytes(svc.get("mem_limit"))
                mswap = parse_mem_bytes(svc.get("memswap_limit"))
                if mem is None or mswap is None or mswap != mem:
                    bad.append(f"{cf.name}:{svc_name} missing memswap_limit==mem_limit")
    return True, bad


def extract_rustfs_and_driver_errors(root: Path, priors: dict[str, Any]) -> list[str]:
    caps = priors["component_capabilities"]
    rustfs_cap = caps["rustfs_strict_full_disk_safety"]
    forbidden = [
        str(d).lower() for d in caps["docker_overlay2_cgroupv2_xfs"].get("forbidden_drivers") or ()
    ]
    drv_re = (
        re.compile(
            r'(?:["\']?storage[-_]driver["\']?\s*[:=]\s*|--storage-driver(?:=|\s+))'
            r'["\']?(?:' + "|".join(re.escape(d) for d in forbidden) + r")"
            r'(?=["\']|\s|,|}|$)',
            re.IGNORECASE,
        )
        if forbidden
        else None
    )
    errs: list[str] = []
    for rel, text in iter_repo_text_files(
        root, ("services", "hosts"), suffixes=frozenset({".yml", ".yaml", ".json", ".toml"})
    ):
        cleaned = "\n".join(ln for ln in text.splitlines() if not ln.lstrip().startswith("#"))
        for tag in extract_rustfs_image_tags(cleaned):
            if not version_in_capability_interval(tag, rustfs_cap):
                errs.append(
                    f"{rel}:rustfs_outside_interval({tag},"
                    + f"[{rustfs_cap['min_version']},{rustfs_cap['max_version_exclusive']}))"
                )
        if drv_re is not None and drv_re.search(cleaned):
            errs.append(f"{rel}:forbidden_docker_storage_driver")
    return errs


_NONPROD_FORBIDDEN_NONPROD_STACK_TYPES = frozenset(
    {
        "vault_policy",
        "vault_approle_auth_backend_role",
        "vault_mount",
        "vault_auth_backend",
    }
)
_OPENBAO_MUTATING_CAPS = frozenset({"create", "update", "delete", "patch", "sudo"})
_OPENBAO_READONLY_CAPS = frozenset({"read", "list"})
_OPENBAO_STAGING_KV_RW_CAPS = frozenset({"create", "read", "update", "delete", "list"})
_OPENBAO_REQUIRED_CI_NONPROD_DENIES = (
    "sys/policies/*",
    "auth/approle/role/*",
    "kv/data/+/production/*",
    "kv/metadata/+/production/*",
)
_OPENBAO_FORBIDDEN_WRITE_PATTERNS = (
    "sys/policies",
    "sys/policies/*",
    "sys/policy",
    "sys/policy/*",
    "auth/+/role",
    "auth/+/role/*",
    "auth/+/roles",
    "auth/+/roles/*",
)
_OPENBAO_FORBIDDEN_PROD_PATTERNS = (
    "kv/data/+/production",
    "kv/data/+/production/*",
    "kv/metadata/+/production",
    "kv/metadata/+/production/*",
)
_OPENBAO_FORBIDDEN_STAGING_PATTERNS = (
    "kv/data/+/staging",
    "kv/data/+/staging/*",
    "kv/metadata/+/staging",
    "kv/metadata/+/staging/*",
)
_OPENBAO_ALLOWED_CI_SYS_READ_PATHS = frozenset({"sys/mounts", "sys/mounts/*", "sys/auth"})
_OPENBAO_ALLOWED_CI_STAGING_KV_RE = re.compile(
    r"^kv/(?:data|metadata)/(?:[A-Za-z0-9_.-]+|\+)/staging/.+$"
)
_OPENBAO_ALLOWED_APP_STAGING_KV_RE = re.compile(
    r"^kv/(?:data|metadata)/[A-Za-z0-9_.-]+/staging/.+$"
)
_OPENBAO_ALLOWED_APP_PROD_KV_RE = re.compile(
    r"^kv/(?:data|metadata)/[A-Za-z0-9_.-]+/production/.+$"
)
_HEREDOC_CHUNK_RE = re.compile(r"<<-?([A-Za-z_][A-Za-z0-9_]*)\n(.*?)\n\s*\1", re.DOTALL)


def _tokenize_openbao_glob(pattern: str) -> list[tuple[str, str]]:
    tokens: list[tuple[str, str]] = []
    for ch in pattern:
        if ch == "*":
            tokens.append(("STAR", ""))
        elif ch == "+":
            tokens.append(("NON_SLASH", ""))
            tokens.append(("NON_SLASH_STAR", ""))
        else:
            tokens.append(("LIT", ch))
    return tokens


def _glob_step(tok: tuple[str, str], ch: str, idx: int) -> int | None:
    kind, val = tok
    if kind == "STAR":
        return idx
    if kind == "NON_SLASH_STAR":
        return idx if ch != "/" else None
    if kind == "NON_SLASH":
        return idx + 1 if ch != "/" else None
    if kind == "LIT" and ch == val:
        return idx + 1
    return None


def _openbao_glob_overlaps(pat_a: str, pat_b: str) -> bool:
    """Exact regular-language intersection for OpenBao path globs ('*'=any, '+'=[^/]+)."""
    ta = _tokenize_openbao_glob(pat_a)
    tb = _tokenize_openbao_glob(pat_b)
    alphabet = {"/", "\x00"}
    for kind, val in (*ta, *tb):
        if kind == "LIT":
            alphabet.add(val)
    start = (0, 0)
    queue = [start]
    seen = {start}
    while queue:
        i, j = queue.pop()
        if i == len(ta) and j == len(tb):
            return True
        if i < len(ta) and ta[i][0] in {"STAR", "NON_SLASH_STAR"} and (i + 1, j) not in seen:
            seen.add((i + 1, j))
            queue.append((i + 1, j))
        if j < len(tb) and tb[j][0] in {"STAR", "NON_SLASH_STAR"} and (i, j + 1) not in seen:
            seen.add((i, j + 1))
            queue.append((i, j + 1))
        if i < len(ta) and j < len(tb):
            for ch in alphabet:
                ni = _glob_step(ta[i], ch, i)
                nj = _glob_step(tb[j], ch, j)
                if ni is not None and nj is not None and (ni, nj) not in seen:
                    seen.add((ni, nj))
                    queue.append((ni, nj))
    return False


def _strip_hcl_heredoc(raw: str) -> str:
    s = str(hcl_unquote(raw)).strip()
    m = re.match(r"^<<-?([A-Za-z_][A-Za-z0-9_]*)\n(.*)\n\s*\1\Z", s, re.DOTALL)
    return m.group(2) if m else s


def _normalize_openbao_policy_hcl(raw: str, *, is_prod_app: bool = False) -> str:
    sample_sp = (
        "__template_app__/production/secret" if is_prod_app else "__template_app__/staging/secret"
    )
    return (
        raw.replace("${vault_mount.kv.path}", "kv")
        .replace("${vault_auth_backend.approle.path}", "approle")
        .replace("${sp}", sample_sp)
    )


def _extract_hcl_policy_source(
    raw_policy: str, label: str, *, is_prod_app: bool, allow_hcl_expr: bool
) -> tuple[str | None, list[str]]:
    raw_str = str(hcl_unquote(raw_policy)).strip()
    if not allow_hcl_expr:
        if "${" in raw_str or raw_str.startswith("<<"):
            return None, [f"{label}:unexpected_unexpanded_hcl_template_in_plan"]
        return raw_str, []
    single = _strip_hcl_heredoc(raw_str)
    if single != raw_str or not (raw_str.startswith("${") and raw_str.endswith("}")):
        return _normalize_openbao_policy_hcl(single, is_prod_app=is_prod_app), []
    inner_expr = raw_str[2:-1].strip()
    chunks = [m.group(2) for m in _HEREDOC_CHUNK_RE.finditer(inner_expr)]
    if not chunks:
        return None, [f"{label}:unparseable_policy_expression"]
    residue = _HEREDOC_CHUNK_RE.sub("", inner_expr)
    if re.search(r"\bpath\b|[{}]", residue):
        return None, [f"{label}:unexpected_policy_tokens_outside_heredoc"]
    joined = "\n\n".join(chunks)
    return _normalize_openbao_policy_hcl(joined, is_prod_app=is_prod_app), []


def _parse_openbao_policy_rules(
    raw_policy: Any,
    label: str,
    *,
    is_prod_app: bool = False,
    allow_hcl_expr: bool = True,
) -> tuple[dict[str, set[str]], set[str], list[str]]:
    if not isinstance(raw_policy, str) or not raw_policy.strip():
        return {}, set(), [f"{label}:non_string_policy"]
    source, src_errs = _extract_hcl_policy_source(
        raw_policy, label, is_prod_app=is_prod_app, allow_hcl_expr=allow_hcl_expr
    )
    if src_errs or source is None:
        return {}, set(), src_errs or [f"{label}:unparseable_policy"]
    try:
        ast_data = hcl2.loads(source)
    except Exception:
        return {}, set(), [f"{label}:unparseable_policy"]
    extra_top = sorted(set(ast_data.keys()) - {"path", "__comments__"})
    if extra_top:
        return {}, set(), [f"{label}:unexpected_policy_directives({extra_top})"]
    path_blocks = ast_data.get("path") or ()
    if not path_blocks:
        return {}, set(), [f"{label}:empty_policy_paths"]
    merged: dict[str, set[str]] = {}
    tainted_non_deny: set[str] = set()
    for block in path_blocks:
        if not isinstance(block, dict):
            continue
        for raw_path, body in block.items():
            if raw_path.startswith("__") or not isinstance(body, dict):
                continue
            pkey = str(hcl_unquote(raw_path))
            caps = {str(hcl_unquote(c)).lower() for c in (body.get("capabilities") or ())}
            merged.setdefault(pkey, set()).update(caps)
            if caps != {"deny"}:
                tainted_non_deny.add(pkey)
    pure_denies = {p for p in merged if p not in tainted_non_deny and merged[p] == {"deny"}}
    return merged, pure_denies, []


def _known_secret_apps_by_env(facts: dict[str, Any] | None) -> tuple[set[str], set[str]]:
    ref_facts = facts if facts is not None else load_facts(FACTS_PATH)
    prod_apps: set[str] = set()
    staging_apps: set[str] = set()
    for app, spec in (ref_facts.get("apps") or {}).items():
        if not isinstance(spec, dict):
            continue
        envs = set(spec.get("envs") or ())
        if "production" in envs:
            prod_apps.add(app.lower())
        if "staging" in envs:
            staging_apps.add(app.lower())
    return prod_apps, staging_apps


def validate_openbao_policy_least_privilege(
    policy_name: str,
    raw_policy: Any,
    label: str,
    resource_lbl: str = "",
    *,
    facts: dict[str, Any] | None = None,
    is_plan: bool = False,
) -> list[str]:
    """Validate an OpenBao policy (HCL template or planned JSON) against least-privilege bounds."""
    prod_apps, staging_apps = _known_secret_apps_by_env(facts)
    name_low = str(hcl_unquote(policy_name)).strip().lower()
    lbl_low = resource_lbl.strip().lower()

    role_kind: str | None = None
    expected_app: str | None = None
    if is_plan and "${" in name_low:
        role_kind = None
    elif name_low == "infra3-ci-nonprod" and lbl_low in {"", "ci_nonprod"}:
        role_kind = "ci_nonprod"
    elif lbl_low in {"", "prod_apps"} and name_low.startswith("infra3-production-"):
        app_part = name_low.removeprefix("infra3-production-")
        if not is_plan and app_part == "${each.value.app}":
            role_kind = "prod_app"
            expected_app = "__template_app__"
        elif app_part in prod_apps:
            role_kind = "prod_app"
            expected_app = app_part
    elif lbl_low in {"", "staging_apps"} and name_low.startswith("infra3-staging-"):
        app_part = name_low.removeprefix("infra3-staging-")
        if not is_plan and app_part == "${each.value.app}":
            role_kind = "staging_app"
            expected_app = "__template_app__"
        elif app_part in staging_apps:
            role_kind = "staging_app"
            expected_app = app_part

    is_prod_app = role_kind == "prod_app"
    rules, pure_denies, errs = _parse_openbao_policy_rules(
        raw_policy, label, is_prod_app=is_prod_app, allow_hcl_expr=not is_plan
    )
    if role_kind is None:
        errs.append(f"{label}:unauthorized_vault_policy({lbl_low}:{name_low})")

    if role_kind == "ci_nonprod":
        for req_deny in _OPENBAO_REQUIRED_CI_NONPROD_DENIES:
            if req_deny not in pure_denies:
                errs.append(f"{label}:missing_deny:{req_deny}")

    for pkey, caps in rules.items():
        non_deny = caps - {"deny"}
        if not non_deny:
            continue
        if (non_deny & _OPENBAO_MUTATING_CAPS) and any(
            _openbao_glob_overlaps(pkey, target) for target in _OPENBAO_FORBIDDEN_WRITE_PATTERNS
        ):
            errs.append(f"{label}:policy_escalation_write({pkey}:{sorted(non_deny)})")
        if role_kind == "prod_app":
            if any(
                _openbao_glob_overlaps(pkey, target)
                for target in _OPENBAO_FORBIDDEN_STAGING_PATTERNS
            ):
                errs.append(f"{label}:prod_policy_covers_staging({pkey}:{sorted(non_deny)})")
            if not (
                _OPENBAO_ALLOWED_APP_PROD_KV_RE.match(pkey) and non_deny <= _OPENBAO_READONLY_CAPS
            ):
                errs.append(f"{label}:disallowed_prod_grant({pkey}:{sorted(non_deny)})")
            elif expected_app and pkey.split("/")[2].lower() != expected_app:
                errs.append(f"{label}:cross_app_prod_grant({pkey}!=app:{expected_app})")
        elif role_kind == "ci_nonprod":
            if any(
                _openbao_glob_overlaps(pkey, target) for target in _OPENBAO_FORBIDDEN_PROD_PATTERNS
            ):
                errs.append(f"{label}:policy_covers_production({pkey}:{sorted(non_deny)})")
            ok_kv = bool(_OPENBAO_ALLOWED_CI_STAGING_KV_RE.match(pkey)) and (
                non_deny <= _OPENBAO_STAGING_KV_RW_CAPS
            )
            ok_sys = (
                pkey in _OPENBAO_ALLOWED_CI_SYS_READ_PATHS and non_deny <= _OPENBAO_READONLY_CAPS
            )
            if not (ok_kv or ok_sys):
                errs.append(f"{label}:disallowed_nonprod_grant({pkey}:{sorted(non_deny)})")
        elif role_kind == "staging_app":
            if any(
                _openbao_glob_overlaps(pkey, target) for target in _OPENBAO_FORBIDDEN_PROD_PATTERNS
            ):
                errs.append(f"{label}:policy_covers_production({pkey}:{sorted(non_deny)})")
            if not (
                _OPENBAO_ALLOWED_APP_STAGING_KV_RE.match(pkey)
                and non_deny <= _OPENBAO_READONLY_CAPS
            ):
                errs.append(f"{label}:disallowed_nonprod_grant({pkey}:{sorted(non_deny)})")
            elif expected_app and pkey.split("/")[2].lower() != expected_app:
                errs.append(f"{label}:cross_app_staging_grant({pkey}!=app:{expected_app})")
        else:
            errs.append(f"{label}:disallowed_grant_on_unauthorized_policy({pkey})")
    return errs


def validate_openbao_approle_least_privilege(
    role_name: Any,
    token_policies: Any,
    legacy_policies: Any,
    label: str,
    resource_lbl: str = "",
    *,
    facts: dict[str, Any] | None = None,
    is_plan: bool = False,
) -> list[str]:
    """Verify AppRole role_name and token_policies enforce strict 1:1 policy scoping."""
    prod_apps, staging_apps = _known_secret_apps_by_env(facts)
    rname = str(hcl_unquote(role_name)).strip().lower() if isinstance(role_name, str) else ""
    lbl_low = resource_lbl.strip().lower()
    if not rname or (is_plan and "${" in rname):
        return [f"{label}:invalid_approle_name"]

    expected_policies: set[str] | None = None
    if rname == "infra3-ci-nonprod" and lbl_low in {"", "ci_nonprod"}:
        expected_policies = (
            {"infra3-ci-nonprod"}
            if is_plan
            else {"infra3-ci-nonprod", "${vault_policy.ci_nonprod.name}"}
        )
    elif lbl_low in {"", "prod_apps"} and rname.startswith("infra3-production-"):
        app_part = rname.removeprefix("infra3-production-")
        if not is_plan and app_part == "${each.value.app}":
            expected_policies = {"${vault_policy.prod_apps[each.key].name}"}
        elif app_part in prod_apps:
            expected_policies = {f"infra3-production-{app_part}"}
    elif lbl_low in {"", "staging_apps"} and rname.startswith("infra3-staging-"):
        app_part = rname.removeprefix("infra3-staging-")
        if not is_plan and app_part == "${each.value.app}":
            expected_policies = {"${vault_policy.staging_apps[each.key].name}"}
        elif app_part in staging_apps:
            expected_policies = {f"infra3-staging-{app_part}"}

    if expected_policies is None:
        return [f"{label}:unauthorized_approle({lbl_low}:{rname})"]
    if not isinstance(token_policies, list) or not token_policies:
        return [f"{label}:missing_token_policies"]
    norm_tp = [str(hcl_unquote(p)).strip().lower() for p in token_policies]
    errs: list[str] = []
    if len(norm_tp) != 1 or norm_tp[0] not in expected_policies:
        errs.append(f"{label}:approle_policy_mismatch({norm_tp})")
    if legacy_policies is not None:
        if not isinstance(legacy_policies, list):
            errs.append(f"{label}:invalid_legacy_policies")
        else:
            norm_lp = [str(hcl_unquote(p)).strip().lower() for p in legacy_policies]
            if any(p not in expected_policies for p in norm_lp):
                errs.append(f"{label}:approle_legacy_policy_escalation({norm_lp})")
    return errs


def extract_public_internal_dns_records(root: Path, internal_domain: str) -> list[str]:
    """Scan stacks/**/*.tf for any public DNS record or public ingress publishing *.in.<domain>."""
    stacks_dir = root / "stacks"
    if not stacks_dir.is_dir():
        return []
    hits: list[str] = []
    markers = (f".{internal_domain.lower()}", ".${local.internal_domain}", ".in.")

    def _walk_public_hostnames(obj: Any, rel: str, in_dns: bool = False) -> None:
        if isinstance(obj, dict):
            for k, v in obj.items():
                if k == "__comments__":
                    continue
                key = str(hcl_unquote(k))
                if (in_dns and key == "name") or key == "hostname":
                    tok_text = " ".join(walk_hcl_tokens(v)).lower()
                    if any(m in tok_text for m in markers):
                        hits.append(f"{rel}:{key}")
                else:
                    _walk_public_hostnames(v, rel, in_dns=in_dns)
        elif isinstance(obj, list):
            for item in obj:
                _walk_public_hostnames(item, rel, in_dns=in_dns)

    for tf in sorted(stacks_dir.rglob("*.tf")):
        rel = tf.relative_to(root).as_posix()
        try:
            ast_data = load_hcl_file(tf)
        except ValueError as exc:
            hits.append(f"{rel}:{exc}")
            continue
        for block in ast_data.get("resource") or ():
            if not isinstance(block, dict):
                continue
            for raw_rt, entries in block.items():
                rt = str(hcl_unquote(raw_rt))
                if rt == "cloudflare_dns_record":
                    _walk_public_hostnames(entries, rel, in_dns=True)
                elif rt == "cloudflare_zero_trust_tunnel_cloudflared_config":
                    _walk_public_hostnames(entries, rel, in_dns=False)
        for loc_blk in ast_data.get("locals") or ():
            _walk_public_hostnames(loc_blk, rel, in_dns=False)
    return hits


def extract_staging_secret_escalation_errors(root: Path) -> list[str]:
    """Verify nonprod/staging Vault policies and Dokploy Access cannot reach prod."""
    secrets_dir = root / "stacks" / "15-secrets"
    if not secrets_dir.is_dir() and root != REPO_ROOT:
        return []
    errs: list[str] = []

    nonprod_dir = secrets_dir / "nonprod"
    if nonprod_dir.is_dir():
        for tf in sorted(nonprod_dir.rglob("*.tf")):
            rel = tf.relative_to(root).as_posix()
            try:
                ast = load_hcl_file(tf)
            except ValueError as exc:
                errs.append(f"{rel}:{exc}")
                continue
            for block in ast.get("resource") or ():
                if not isinstance(block, dict):
                    continue
                for raw_rt, entries in block.items():
                    if raw_rt.startswith("__") or not isinstance(entries, dict):
                        continue
                    rt = str(hcl_unquote(raw_rt))
                    for raw_lbl, body in entries.items():
                        if raw_lbl.startswith("__"):
                            continue
                        lbl = str(hcl_unquote(raw_lbl))
                        if rt in _NONPROD_FORBIDDEN_NONPROD_STACK_TYPES:
                            errs.append(f"{rel}:nonprod_declares_{rt}.{lbl}")
                        elif "production" in "\n".join(walk_hcl_tokens(body)).lower():
                            errs.append(f"{rel}:{rt}.{lbl}:references_production")

    prod_dir = secrets_dir / "prod"
    if not prod_dir.is_dir():
        errs.append("missing stacks/15-secrets/prod")
    else:
        found_ci_nonprod = False
        found_staging_apps = False
        for tf in sorted(prod_dir.rglob("*.tf")):
            rel = tf.relative_to(root).as_posix()
            rows, dups, perr = extract_hcl_resources(
                tf, frozenset({"vault_policy", "vault_approle_auth_backend_role"})
            )
            if perr or dups:
                errs.append(f"{rel}:{perr or dups}")
                continue
            for rt, raw_lbl, body in rows:
                lbl = str(hcl_unquote(raw_lbl))
                if rt == "vault_policy":
                    name_val = str(hcl_unquote(body.get("name") or ""))
                    if lbl == "ci_nonprod":
                        found_ci_nonprod = True
                    if lbl == "staging_apps":
                        found_staging_apps = True
                    errs.extend(
                        validate_openbao_policy_least_privilege(
                            name_val, body.get("policy"), f"{rel}:{lbl}", lbl, is_plan=False
                        )
                    )
                else:
                    errs.extend(
                        validate_openbao_approle_least_privilege(
                            body.get("role_name"),
                            body.get("token_policies"),
                            body.get("policies"),
                            f"{rel}:approle.{lbl}",
                            lbl,
                            is_plan=False,
                        )
                    )
        if not found_ci_nonprod:
            errs.append("missing vault_policy.ci_nonprod in stacks/15-secrets/prod")
        if not found_staging_apps:
            errs.append("missing vault_policy.staging_apps in stacks/15-secrets/prod")

    base_dir = root / "stacks" / "10-base"
    if base_dir.is_dir():
        for tf in sorted(base_dir.glob("*.tf")):
            rel = tf.relative_to(root).as_posix()
            try:
                ast = load_hcl_file(tf)
            except ValueError as exc:
                errs.append(f"{rel}:{exc}")
                continue
            for loc_blk in ast.get("locals") or ():
                if not isinstance(loc_blk, dict):
                    continue
                tcp_apps = loc_blk.get("tcp_access_apps")
                if not isinstance(tcp_apps, dict):
                    continue
                for app_key, app_cfg in tcp_apps.items():
                    if app_key.startswith("__") or not isinstance(app_cfg, dict):
                        continue
                    if "staging" not in app_key.lower() and app_cfg.get("allow_ci_staging") is True:
                        errs.append(f"{rel}:tcp_access_apps.{app_key}:allow_ci_staging_true")
    return errs


def extract_ansible_pull_script_errors(root: Path) -> list[str]:
    """Verify required scripts/ansible_pull_run.sh exists (behavior covered by pytest)."""
    script = root / "scripts" / "ansible_pull_run.sh"
    if not (root == REPO_ROOT or (root / "scripts").is_dir()):
        return []
    if not script.is_file():
        return ["missing required scripts/ansible_pull_run.sh"]
    return []


_UNSEAL_SERVICE_NAMES = frozenset({"infra3-openbao-unseal", "infra3-openbao-unseal.service"})
_TRUTHY_ENABLED = frozenset({"true", "yes", "1"})
_FALSY_BOOL = frozenset({"false", "no", "0"})


def extract_dokploy_unseal_timers(root: Path) -> dict[str, int] | None:
    """Return parsed integer unseal timer settings from dokploy00 playbook, or None if absent."""
    pb = root / "hosts" / "dokploy00" / "playbook.yml"
    if not pb.is_file():
        return None
    errs: list[str] = []
    try:
        data = strict_yaml_load(pb.read_text(encoding="utf-8"), pb.name, errs)
    except Exception:
        return None
    if errs:
        return None
    copy_tasks: list[dict[str, Any]] = []
    for task in iter_ansible_tasks(data):
        for mod in _COPY_MODULES & set(task):
            args = task.get(mod)
            if isinstance(args, dict) and str(args.get("dest") or "") == "/etc/openbao/unseal.env":
                copy_tasks.append(args)
    if len(copy_tasks) != 1 or not isinstance(copy_tasks[0].get("content"), str):
        return None
    env_vals = dotenv_values(stream=io.StringIO(copy_tasks[0]["content"]))
    parsed: dict[str, int] = {}
    for key in (
        "UNSEAL_WAN_PROBE_INTERVAL_SEC",
        "UNSEAL_BACKOFF_INITIAL_SEC",
        "UNSEAL_BACKOFF_MULTIPLIER",
        "UNSEAL_BACKOFF_CAP_SEC",
    ):
        raw = env_vals.get(key)
        if raw is None:
            continue
        try:
            parsed[key] = int(str(raw).strip())
        except ValueError:
            continue
    return parsed


def extract_dokploy_unseal_fact(
    root: Path, op_quota: dict[str, Any] | None = None
) -> tuple[str, str]:
    """Verify dokploy00 declares enabled infra3-openbao-unseal service and valid unseal.env."""
    pb = root / "hosts" / "dokploy00" / "playbook.yml"
    if not pb.is_file():
        return "PENDING", "hosts/dokploy00/playbook.yml missing for OpenBao unseal check"
    errs: list[str] = []
    try:
        data = strict_yaml_load(pb.read_text(encoding="utf-8"), pb.name, errs)
    except Exception as exc:
        return "FAIL", f"invalid dokploy00 playbook YAML: {exc}"
    if errs:
        return "FAIL", str(errs)

    svc_tasks: list[dict[str, Any]] = []
    copy_tasks: list[dict[str, Any]] = []
    for task in iter_ansible_tasks(data):
        for mod in _SVC_MODULES & set(task):
            args = task.get(mod)
            if isinstance(args, dict) and str(args.get("name") or "") in _UNSEAL_SERVICE_NAMES:
                svc_tasks.append({"args": args, "when": task.get("when")})
        for mod in _COPY_MODULES & set(task):
            args = task.get(mod)
            if isinstance(args, dict) and str(args.get("dest") or "") == "/etc/openbao/unseal.env":
                copy_tasks.append({"args": args, "when": task.get("when")})

    if not svc_tasks and not copy_tasks:
        return "PENDING", "dokploy00 OpenBao unseal unit not yet declared in playbook"
    if len(svc_tasks) < 1 or len(copy_tasks) != 1:
        return (
            "FAIL",
            f"dokploy00 playbook must declare at least 1 infra3-openbao-unseal service "
            f"(got {len(svc_tasks)}) and exactly 1 /etc/openbao/unseal.env copy task "
            f"(got {len(copy_tasks)})",
        )
    copy_entry = copy_tasks[0]
    if copy_entry["when"] is False:
        return "FAIL", "dokploy00 OpenBao unseal task must not be disabled with when: false"
    force_val = copy_entry["args"].get("force")
    if force_val is False or (
        isinstance(force_val, str) and force_val.strip().lower() in _FALSY_BOOL
    ):
        return (
            "FAIL",
            "dokploy00 /etc/openbao/unseal.env copy task must not set force: false",
        )
    has_enabled_svc = False
    for svc_entry in svc_tasks:
        if svc_entry["when"] is False:
            return "FAIL", "dokploy00 OpenBao unseal task must not be disabled with when: false"
        sargs = svc_entry["args"]
        en = sargs.get("enabled")
        svc_enabled_true = en is True or (
            isinstance(en, str) and en.strip().lower() in _TRUTHY_ENABLED
        )
        svc_enabled_false = en is False or (
            isinstance(en, str) and en.strip().lower() in _FALSY_BOOL
        )
        masked = sargs.get("masked")
        svc_masked = masked is True or (
            isinstance(masked, str) and masked.strip().lower() in _TRUTHY_ENABLED
        )
        svc_state = str(sargs.get("state") or "").strip().lower()
        if svc_enabled_false or svc_masked or svc_state == "stopped":
            return (
                "FAIL",
                "dokploy00 infra3-openbao-unseal must be enabled, unmasked, and not stopped",
            )
        if svc_enabled_true:
            has_enabled_svc = True
    if not has_enabled_svc:
        return (
            "FAIL",
            "dokploy00 infra3-openbao-unseal service must include an enabled task",
        )
    unseal_env_content = copy_entry["args"].get("content")
    if not isinstance(unseal_env_content, str):
        return "FAIL", "dokploy00 /etc/openbao/unseal.env copy task must define string content"

    env_vals = dotenv_values(stream=io.StringIO(unseal_env_content))
    del op_quota
    domain_mins = {
        "UNSEAL_WAN_PROBE_INTERVAL_SEC": 0,
        "UNSEAL_BACKOFF_INITIAL_SEC": 1,
        "UNSEAL_BACKOFF_MULTIPLIER": 1,
        "UNSEAL_BACKOFF_CAP_SEC": 1,
    }
    bad: list[str] = []
    for key, min_domain in domain_mins.items():
        raw = env_vals.get(key)
        if raw is None:
            bad.append(f"missing {key}")
            continue
        try:
            parsed = int(str(raw).strip())
        except ValueError:
            bad.append(f"non-integer {key}={raw!r}")
            continue
        if parsed < min_domain:
            bad.append(f"{key}={parsed} < {min_domain}")
    if bad:
        return "FAIL", f"dokploy00 unseal.env schema violations: {', '.join(bad)}"
    return "PASS", "dokploy00 OpenBao unseal service and unseal.env parameters extracted"


_EXPECTED_BACKUP_TIMERS = (
    ("data00", "24h"),
    ("prod00", "24h"),
    ("ubuntu100", "168h"),
)


def extract_host_backup_timer_errors(root: Path) -> list[str]:
    """Verify data00, prod00, and ubuntu100 declare and enable infra3-backup-verify.timer."""
    hosts_dir = root / "hosts"
    if root != REPO_ROOT and not all(
        (hosts_dir / h / "playbook.yml").is_file() for h, _ in _EXPECTED_BACKUP_TIMERS
    ):
        return []
    errs: list[str] = []
    for host, expected_period in _EXPECTED_BACKUP_TIMERS:
        pb = hosts_dir / host / "playbook.yml"
        if not pb.is_file():
            errs.append(f"missing hosts/{host}/playbook.yml for backup timer check")
            continue
        perrs: list[str] = []
        try:
            data = strict_yaml_load(pb.read_text(encoding="utf-8"), pb.name, perrs)
        except Exception as exc:
            errs.append(f"hosts/{host}/playbook.yml: invalid YAML: {exc}")
            continue
        if perrs:
            errs.extend(f"hosts/{host}/playbook.yml:{e}" for e in perrs)
            continue

        svc_unit_bodies: list[str] = []
        timer_unit_bodies: list[str] = []
        timer_enable_tasks: list[dict[str, Any]] = []
        for task in iter_ansible_tasks(data):
            for mod in _COPY_MODULES & set(task):
                args = task.get(mod)
                if not isinstance(args, dict):
                    continue
                dest = str(args.get("dest") or "")
                content = args.get("content")
                if dest == "/etc/systemd/system/infra3-backup-verify.service":
                    if task.get("when") is False or not isinstance(content, str):
                        errs.append(f"hosts/{host}: invalid infra3-backup-verify.service task")
                    else:
                        svc_unit_bodies.append(content)
                elif dest == "/etc/systemd/system/infra3-backup-verify.timer":
                    if task.get("when") is False or not isinstance(content, str):
                        errs.append(f"hosts/{host}: invalid infra3-backup-verify.timer task")
                    else:
                        timer_unit_bodies.append(content)
            for mod in _SVC_MODULES & set(task):
                args = task.get(mod)
                if (
                    isinstance(args, dict)
                    and str(args.get("name") or "") == "infra3-backup-verify.timer"
                ):
                    timer_enable_tasks.append({"args": args, "when": task.get("when")})

        if len(svc_unit_bodies) != 1:
            errs.append(
                f"hosts/{host}: expected 1 infra3-backup-verify.service unit "
                f"(got {len(svc_unit_bodies)})"
            )
        else:
            sbody = svc_unit_bodies[0]
            if "ExecStart=/usr/local/sbin/infra3-backup-verify scheduled-run" not in sbody:
                errs.append(f"hosts/{host}: service missing scheduled-run ExecStart")
            if "EnvironmentFile=/etc/infra3/backup.env" not in sbody or (
                "EnvironmentFile=-/etc/infra3/backup.env" in sbody
            ):
                errs.append(
                    f"hosts/{host}: service must require mandatory "
                    "EnvironmentFile=/etc/infra3/backup.env"
                )
        if len(timer_unit_bodies) != 1:
            errs.append(
                f"hosts/{host}: expected 1 infra3-backup-verify.timer unit "
                f"(got {len(timer_unit_bodies)})"
            )
        elif f"OnUnitActiveSec={expected_period}" not in timer_unit_bodies[0]:
            errs.append(
                f"hosts/{host}: timer missing OnUnitActiveSec={expected_period}"
            )

        enabled_ok = False
        for entry in timer_enable_tasks:
            if entry["when"] is False:
                errs.append(f"hosts/{host}: backup timer task disabled with when: false")
                continue
            sargs = entry["args"]
            en = sargs.get("enabled")
            is_true = en is True or (
                isinstance(en, str) and en.strip().lower() in _TRUTHY_ENABLED
            )
            is_false = en is False or (
                isinstance(en, str) and en.strip().lower() in _FALSY_BOOL
            )
            masked = sargs.get("masked")
            is_masked = masked is True or (
                isinstance(masked, str) and masked.strip().lower() in _TRUTHY_ENABLED
            )
            state = str(sargs.get("state") or "").strip().lower()
            if is_false or is_masked or state == "stopped":
                errs.append(f"hosts/{host}: infra3-backup-verify.timer disabled/masked/stopped")
            elif is_true:
                enabled_ok = True
        if not enabled_ok:
            errs.append(f"hosts/{host}: infra3-backup-verify.timer not enabled")
    return errs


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


def find_authentik_hits(root: Path) -> list[str]:
    return [
        rel
        for rel, text in iter_repo_text_files(
            root,
            ("services", "modules", "stacks", "hosts", "scripts"),
            suffixes=SCAN_TEXT_SUFFIXES,
            extra_files=("facts.yaml",),
        )
        if _AUTHENTIK_RE.search(text)
    ]


def find_substring_hits(
    root: Path,
    subdirs: tuple[str, ...],
    tokens: tuple[str, ...],
    *,
    suffixes: frozenset[str] | None = None,
    extra_files: tuple[str, ...] = (),
    case_insensitive: bool = False,
) -> list[str]:
    hits: list[str] = []
    for rel, text in iter_repo_text_files(
        root, subdirs, suffixes=suffixes, extra_files=extra_files
    ):
        hay = text.lower() if case_insensitive else text
        found = [t for t in tokens if (t.lower() if case_insensitive else t) in hay]
        if found:
            hits.append(f"{rel}:{found}")
    return hits


_CONTROL_PLANE_GLUE_DIRS = ("scripts", ".github/actions", "stacks")


def extract_glue_to_compose_ratio_facts(
    root: Path,
    *,
    app_task_owners_ok: bool = True,
) -> dict[str, Any]:
    """Count unique control-plane *.{sh,py} lines vs declarative services/**/*.{yaml,yml,xml}."""
    services_dir = root / "services"
    compose_files = (
        sorted([*services_dir.rglob("compose.yaml"), *services_dir.rglob("compose.yml")])
        if services_dir.is_dir()
        else []
    )
    if len(compose_files) < 2:
        return {"present": False}

    glue_lines = 0
    seen_digests: set[str] = set()
    dup_files: list[str] = []
    for sub in _CONTROL_PLANE_GLUE_DIRS:
        gdir = root / sub
        if not gdir.is_dir():
            continue
        for p in sorted(gdir.rglob("*")):
            if not p.is_file() or p.suffix.lower() not in {".sh", ".py"}:
                continue
            low_name = p.name.lower()
            if low_name.startswith(("app_verify", "app_benchmark", "test_app_")):
                dup_files.append(p.relative_to(root).as_posix())
            raw_bytes = p.read_bytes()
            digest = hashlib.sha256(raw_bytes).hexdigest()
            if digest in seen_digests:
                continue
            seen_digests.add(digest)
            glue_lines += len(raw_bytes.decode("utf-8", errors="replace").splitlines())

    raw_compose_lines = sum(
        len(p.read_text(encoding="utf-8").splitlines())
        for p in sorted(services_dir.rglob("*"))
        if p.is_file() and p.suffix.lower() in {".yaml", ".yml", ".xml"}
    )
    return {
        "present": True,
        "glue_lines": glue_lines,
        "compose_lines": max(raw_compose_lines, 1),
        "raw_compose_lines": raw_compose_lines,
        "duplicates_app_glue": (not app_task_owners_ok) or bool(dup_files),
        "dup_files": dup_files,
    }


_HYGIENE_SKIP_PARTS = frozenset(
    {".git", ".venv", "__pycache__", ".pytest_cache", ".ruff_cache", ".terraform"}
)
_HYGIENE_CACHE: dict[tuple[str, str], list[str]] = {}


def check_cached_public_hygiene(root: Path, facts: dict[str, Any]) -> list[str]:
    """Run lib.engine.hygiene.validate_public_hygiene cached by SHA-256 content digest."""
    hasher = hashlib.sha256()
    for p in sorted(root.rglob("*")):
        if any(part in _HYGIENE_SKIP_PARTS for part in p.parts):
            continue
        try:
            if p.is_symlink() or not p.is_file():
                continue
            rel = p.relative_to(root).as_posix()
            data = p.read_bytes()
        except OSError:
            continue
        hasher.update(rel.encode("utf-8"))
        hasher.update(b"\0")
        hasher.update(str(len(data)).encode("ascii"))
        hasher.update(b"\0")
        hasher.update(data)
        hasher.update(b"\0")
    key = (str(root.resolve()), hasher.hexdigest())
    if key not in _HYGIENE_CACHE:
        _HYGIENE_CACHE[key] = validate_public_hygiene(root, facts=facts)
    return list(_HYGIENE_CACHE[key])


def _volume_targets_secrets(entry: Any) -> tuple[bool, str | None]:
    if isinstance(entry, str):
        parts = entry.split(":")
        if len(parts) < 2:
            return False, None
        src, tgt = parts[0].strip(), parts[1].strip()
        if tgt == "/secrets" or tgt.startswith("/secrets/"):
            return True, src
        return False, None
    if isinstance(entry, dict):
        tgt = str(entry.get("target") or "").strip()
        if tgt == "/secrets" or tgt.startswith("/secrets/"):
            if str(entry.get("type") or "volume").strip() != "volume":
                return True, ""
            return True, str(entry.get("source") or "").strip()
    return False, None


def extract_non_tmpfs_secret_mount_errors(root: Path) -> list[str]:
    """Verify every /secrets mount in services/*/compose.yaml uses a tmpfs named volume."""
    services_dir = root / "services"
    files = (
        sorted([*services_dir.rglob("compose.yaml"), *services_dir.rglob("compose.yml")])
        if services_dir.is_dir()
        else []
    )
    if not files:
        return ["missing services/*/compose.yaml for tmpfs secret mount check"]
    errs: list[str] = []
    seen_secret_mounts = 0
    has_vault_agent = False
    for cf in files:
        rel = cf.relative_to(root).as_posix()
        raw_text = cf.read_text(encoding="utf-8")
        if "vault-agent" in raw_text:
            has_vault_agent = True
        yerrs: list[str] = []
        doc = strict_yaml_load(raw_text, rel, yerrs)
        if yerrs or not isinstance(doc, dict):
            errs.extend(yerrs or [f"{rel}: compose must parse to a YAML mapping"])
            continue
        top_vols = doc.get("volumes") if isinstance(doc.get("volumes"), dict) else {}
        svcs = doc.get("services") if isinstance(doc.get("services"), dict) else {}
        for sname, sbody in svcs.items():
            if not isinstance(sbody, dict):
                continue
            for entry in sbody.get("volumes") or ():
                is_sec, src = _volume_targets_secrets(entry)
                if not is_sec:
                    continue
                seen_secret_mounts += 1
                if not src or src.startswith((".", "/", "~")) or src not in top_vols:
                    errs.append(f"{rel}:{sname}:non_named_secret_mount({src!r})")
                    continue
                vdef = top_vols.get(src)
                drv_opts = vdef.get("driver_opts") if isinstance(vdef, dict) else None
                vtype = (
                    str((drv_opts or {}).get("type") or "")
                    if isinstance(drv_opts, dict)
                    else ""
                )
                vdev = (
                    str((drv_opts or {}).get("device") or "")
                    if isinstance(drv_opts, dict)
                    else ""
                )
                if vtype != "tmpfs" or vdev != "tmpfs":
                    errs.append(
                        f"{rel}:{sname}:secret_volume_not_tmpfs({src}:type={vtype!r},dev={vdev!r})"
                    )
    if seen_secret_mounts == 0 and (root == REPO_ROOT or has_vault_agent):
        errs.append("no /secrets tmpfs mount found in services/*/compose.yaml")
    return errs


_UNSEAL_PROBE_CACHE: dict[str, list[str]] = {}


def _make_unseal_probe_handler(state: dict[str, Any], op_log: Path) -> type[BaseHTTPRequestHandler]:
    def _count_op() -> int:
        if not op_log.is_file():
            return 0
        return len([ln for ln in op_log.read_text(encoding="utf-8").splitlines() if ln.strip()])

    class _Handler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:
            del format, args

        def _send_json(self, code: int, payload: dict[str, Any]) -> None:
            raw = json.dumps(payload).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def do_HEAD(self) -> None:
            if self.path != "/wan":
                self.send_response(404)
                self.end_headers()
                return
            state["wan_calls"] += 1
            if state["wan_calls"] <= 4:
                state["op_during_wan_down"] = max(state["op_during_wan_down"], _count_op())
                self.send_response(503)
            else:
                self.send_response(200)
            self.end_headers()

        def do_GET(self) -> None:
            if self.path == "/v1/sys/seal-status":
                self._send_json(200, {"initialized": True, "sealed": not state["unsealed"]})
                return
            self.do_HEAD()

        def do_POST(self) -> None:
            clen = int(self.headers.get("Content-Length") or "0")
            if clen > 0:
                self.rfile.read(clen)
            if self.path == "/v1/sys/unseal":
                state["unsealed"] = True
                self._send_json(200, {"initialized": True, "sealed": False})
                return
            self._send_json(404, {"error": "not found"})

    return _Handler


def _probe_openbao_unseal_behavior(script_path: Path) -> list[str]:
    """Run scripts/openbao_unseal.sh against a loopback mock simulating 4 WAN outages."""
    with tempfile.TemporaryDirectory() as tmp:
        tdir = Path(tmp)
        token_file = tdir / "op.token"
        token_file.write_text("test-op-token\n", encoding="utf-8")
        op_log = tdir / "op.log"
        fake_op = tdir / "fake_op"
        fake_op.write_text(
            f'#!/usr/bin/env bash\necho "$*" >> "{op_log}"\necho "test-unseal-share"\n',
            encoding="utf-8",
        )
        fake_op.chmod(0o755)
        state: dict[str, Any] = {"unsealed": False, "wan_calls": 0, "op_during_wan_down": 0}
        server = HTTPServer(("127.0.0.1", 0), _make_unseal_probe_handler(state, op_log))
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            env = {
                "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
                "HOME": tmp,
                "OPENBAO_ADDR": f"http://127.0.0.1:{port}",
                "UNSEAL_WAN_PROBE_URL": f"http://127.0.0.1:{port}/wan",
                "OP_SERVICE_ACCOUNT_TOKEN_FILE": str(token_file),
                "OP_BIN": str(fake_op),
                "OP_CALL_LOG": str(op_log),
                "SLEEP_BIN": "true",
            }
            proc = subprocess.run(
                ["bash", str(script_path)],
                env=env,
                capture_output=True,
                text=True,
                check=False,
                timeout=10,
            )
        except subprocess.TimeoutExpired:
            return ["openbao_unseal_probe_timeout"]
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=2)
        total_op = (
            len([ln for ln in op_log.read_text(encoding="utf-8").splitlines() if ln.strip()])
            if op_log.is_file()
            else 0
        )
    errs: list[str] = []
    if proc.returncode != 0 or not state["unsealed"]:
        errs.append(f"unseal_failed(rc={proc.returncode},unsealed={state['unsealed']})")
    if state["wan_calls"] < 5:
        errs.append(f"retry_aborted_during_wan_outage(wan_calls={state['wan_calls']})")
    if state["op_during_wan_down"] > 0:
        errs.append(f"op_called_while_wan_down(count={state['op_during_wan_down']})")
    if total_op != 1:
        errs.append(f"unexpected_op_call_count(total_op={total_op})")
    return errs


def extract_openbao_retry_loop_errors(root: Path) -> list[str]:
    """Verify scripts/openbao_unseal.sh retries unboundedly behind a WAN probe before op read."""
    script_path = root / "scripts" / "openbao_unseal.sh"
    if not script_path.is_file():
        return ["missing scripts/openbao_unseal.sh"]
    errs: list[str] = []
    dk_status, dk_detail = extract_dokploy_unseal_fact(root)
    if dk_status != "PASS":
        errs.append(f"dokploy_unseal_fact={dk_status}:{dk_detail}")
    digest = hashlib.sha256(script_path.read_bytes()).hexdigest()
    if digest not in _UNSEAL_PROBE_CACHE:
        _UNSEAL_PROBE_CACHE[digest] = _probe_openbao_unseal_behavior(script_path)
    errs.extend(_UNSEAL_PROBE_CACHE[digest])
    return errs


_SCALAR_MACHINE_REF_RE = re.compile(
    r"local\.(?:facts|names)\.machines(?:\.[A-Za-z0-9_-]+|\[[^\]\n]+\])\.[A-Za-z0-9_-]+"
)
_MACHINE_ITER_RE = re.compile(
    r"\b(?:in|keys\s*\(|values\s*\()\s*local\.(?:facts|names)\.machines\b"
)
_LOCAL_REF_RE = re.compile(r"\blocal\.([A-Za-z_][A-Za-z0-9_-]*)\b")


def _collect_base_locals(base_dir: Path, root: Path, errs: list[str]) -> dict[str, str]:
    locals_map: dict[str, str] = {}
    for tf in sorted(base_dir.glob("*.tf")):
        rel = tf.relative_to(root).as_posix()
        try:
            ast = load_hcl_file(tf)
        except ValueError as exc:
            errs.append(f"{rel}:{exc}")
            continue
        for blk in ast.get("locals") or ():
            if not isinstance(blk, dict):
                continue
            for key, val in blk.items():
                if key.startswith("__"):
                    continue
                if key in locals_map:
                    errs.append(f"{rel}:duplicate_local({key})")
                locals_map[key] = "\n".join(walk_hcl_tokens(val))
    return locals_map


def _check_managed_routes_taint(locals_map: dict[str, str], errs: list[str]) -> None:
    if "managed_routes" not in locals_map:
        errs.append("missing managed_routes local in stacks/10-base/*.tf")
        return
    refs = {k: set(_LOCAL_REF_RE.findall(v)) for k, v in locals_map.items()}
    tainted = {
        k
        for k, toks in locals_map.items()
        if ".machines" in _SCALAR_MACHINE_REF_RE.sub("", toks) or _MACHINE_ITER_RE.search(toks)
    }
    changed = True
    while changed:
        changed = False
        for k, dep_set in refs.items():
            if k not in tainted and (dep_set & tainted):
                tainted.add(k)
                changed = True
    reachable: set[str] = set()
    stack = ["managed_routes"]
    while stack:
        cur = stack.pop()
        if cur in reachable:
            continue
        reachable.add(cur)
        for nxt in refs.get(cur, ()):
            if nxt not in reachable:
                stack.append(nxt)
    bad = sorted(reachable & tainted)
    if bad:
        errs.append(f"stacks/10-base:managed_routes_tainted_by_machines({bad})")


def extract_vm_public_dns_coupling_errors(root: Path) -> list[str]:
    """Verify cloudflare_dns_record resources never derive from facts.yaml machines."""
    base_dir = root / "stacks" / "10-base"
    if not base_dir.is_dir():
        return ["missing stacks/10-base directory"]
    tf_files = sorted((root / "stacks").rglob("*.tf"))
    errs: list[str] = []
    dns_count = 0
    for tf in tf_files:
        rel = tf.relative_to(root).as_posix()
        rows, dups, perr = extract_hcl_resources(tf, frozenset({"cloudflare_dns_record"}))
        if perr or dups:
            errs.append(f"{rel}:{perr or dups}")
            continue
        for _rt, lbl, body in rows:
            dns_count += 1
            if not rel.startswith("stacks/10-base/"):
                errs.append(f"{rel}:{lbl}:cloudflare_dns_record_outside_10_base")
            fe_raw = str(hcl_unquote(body.get("for_each", ""))).strip()
            fe_inner = (
                fe_raw[2:-1].strip()
                if fe_raw.startswith("${") and fe_raw.endswith("}")
                else fe_raw
            )
            if fe_inner != "local.managed_routes" or "machines" in fe_inner:
                errs.append(f"{rel}:{lbl}:unsafe_dns_for_each({fe_raw!r})")
    if dns_count == 0:
        errs.append("no cloudflare_dns_record resource found under stacks/")
    locals_map = _collect_base_locals(base_dir, root, errs)
    _check_managed_routes_taint(locals_map, errs)
    return errs
