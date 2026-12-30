"""Stage 1 OpenTofu HCL/JSON extractors for foundation, Access, and 10-base DNS."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

import hcl2

from formal.engine.paths import FACTS_PATH, load_facts
from formal.model.extractors.openbao_kv import (
    VAULT_KV_SECRET_V2_TYPE,
    has_lifecycle_prevent_destroy,
    validate_vault_kv_secret_v2_hcl,
)
from formal.model.ir_inventory import OUT_OF_POOL_HOSTS
from formal.model.parsers import (
    extract_hcl_disks,
    extract_hcl_resources,
    extract_hcl_vm_resources,
    hcl_unquote,
    load_hcl_file,
    walk_hcl_tokens,
)

FORBIDDEN_FOUNDATION_TOKENS = (*sorted(OUT_OF_POOL_HOSTS), "Sys.Modify", "Perm.Modify")
_ACCESS_RESOURCE_TYPES = frozenset(
    {
        "cloudflare_zero_trust_access_application",
        "cloudflare_access_application",
        "cloudflare_zero_trust_access_policy",
        "cloudflare_access_policy",
    }
)
_PVE_VNC_REGEX = "^/api2/json/nodes/[^/]+/(qemu|lxc)/[0-9]+/vncwebsocket$"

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
        "cloudflare_d1_database",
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
    return has_lifecycle_prevent_destroy(body)


def _known_apps_by_env(root: Path) -> tuple[set[str], set[str]]:
    fpath = root / "facts.yaml" if (root / "facts.yaml").is_file() else FACTS_PATH
    facts = load_facts(fpath)
    prod_apps: set[str] = set()
    staging_apps: set[str] = set()
    for app, spec in (facts.get("apps") or {}).items():
        if not isinstance(spec, dict):
            continue
        envs = set(spec.get("envs") or ())
        if "production" in envs:
            prod_apps.add(str(app).lower())
        if "staging" in envs:
            staging_apps.add(str(app).lower())
    return prod_apps, staging_apps


def extract_stack_deletion_protection_errors(root: Path) -> list[str]:
    """Verify every stack resource is classified and stateful mounts enforce prevent_destroy."""
    stacks_dir = root / "stacks"
    if not stacks_dir.is_dir():
        return []
    prod_apps, staging_apps = _known_apps_by_env(root)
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
                    if rt == VAULT_KV_SECRET_V2_TYPE:
                        errs.extend(
                            validate_vault_kv_secret_v2_hcl(
                                rel, lbl, body, prod_apps=prod_apps, staging_apps=staging_apps
                            )
                        )
                    elif rt in STATEFUL_PROTECTED_RESOURCE_TYPES:
                        if not _has_prevent_destroy(body):
                            errs.append(f"{rel}:{rt}.{lbl}:missing_prevent_destroy")
                    elif rt not in STATELESS_RESOURCE_TYPES:
                        errs.append(f"{rel}:{rt}.{lbl}:unclassified_resource_type")
    return errs


def extract_foundation_facts(root: Path) -> dict[str, Any]:
    """Extract host-ref, on_boot, protection/prevent_destroy, and disk discard facts."""
    fdir = root / "stacks" / "00-foundation"
    tf_files = sorted(fdir.rglob("*.tf")) if fdir.is_dir() else []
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
        hits = [
            t for t in FORBIDDEN_FOUNDATION_TOKENS if re.search(rf"\b{re.escape(t)}\b", tok_text)
        ]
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


def extract_access_targets(body: dict[str, Any]) -> list[str]:
    """Extract Access app target strings from HCL AST or `tofu show -json`, failing closed."""
    targets: list[str] = []
    for k in ("domain", "path"):
        val = body.get(k)
        if isinstance(val, str):
            targets.append(str(hcl_unquote(val)))
        elif val is not None:
            targets.append("<non_uri_destination>")
    shd = body.get("self_hosted_domains")
    if shd is not None:
        if isinstance(shd, (list, tuple)):
            for item in shd:
                if isinstance(item, str):
                    targets.append(str(hcl_unquote(item)))
                else:
                    targets.append("<non_uri_destination>")
        else:
            targets.append("<non_uri_destination>")
    dests = body.get("destinations")
    if dests is not None:
        if isinstance(dests, (list, tuple)):
            for item in dests:
                if (
                    isinstance(item, dict)
                    and isinstance(item.get("uri"), str)
                    and item["uri"].strip()
                    and not (set(item) - {"type", "uri"})
                ):
                    targets.append(str(hcl_unquote(item["uri"])))
                else:
                    targets.append("<non_uri_destination>")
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
                    app_targets=[] if standalone else extract_access_targets(body),
                    raw_policies=body if standalone else body.get("policies"),
                    allow_hcl_expr=True,
                )
            )
    return base_count, bad
