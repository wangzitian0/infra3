"""Stage 1 OpenBao vault_kv_secret_v2 and static batch for_each validators."""

from __future__ import annotations

import re
from typing import Any

import hcl2

from formal.model.parsers import hcl_unquote

VAULT_KV_SECRET_V2_TYPE = "vault_kv_secret_v2"
ALLOWED_BACKUP_HOSTS = frozenset({"dokploy00", "data00", "prod00"})
ALLOWED_CI_MONITORING_ENVS = frozenset({"staging", "production"})
_DESTRUCTIVE_ACTIONS = frozenset({"delete", "forget"})
_ALLOWED_LOCAL_INSTANCE_SETS = frozenset(
    {
        "local.prod_instances",
        "${local.prod_instances}",
        "local.staging_instances",
        "${local.staging_instances}",
    }
)
_SAFE_LEAF_RE = re.compile(r"^[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)*$")
_TOSET_RE = re.compile(r"^toset\s*\(\s*(\[[\s\S]*\])\s*\)\Z")


def has_lifecycle_prevent_destroy(body: dict[str, Any]) -> bool:
    lc = body.get("lifecycle") or ()
    pd_vals = [b.get("prevent_destroy") for b in lc if isinstance(b, dict)]
    return bool(pd_vals) and all(v is True for v in pd_vals)


def validate_static_batch_for_each(
    for_each: Any, allowed: frozenset[str], label: str
) -> list[str]:
    """Require a non-empty static toset([...]) subset of `allowed` (zero dynamic exprs/maps)."""
    if not isinstance(for_each, str):
        return [f"{label}:invalid_batch_for_each({type(for_each).__name__})"]
    raw = str(hcl_unquote(for_each)).strip()
    if raw.startswith("${") and raw.endswith("}"):
        raw = raw[2:-1].strip()
    if "${" in raw or "%{" in raw:
        return [f"{label}:dynamic_batch_for_each({raw!r})"]
    m = _TOSET_RE.match(raw)
    if not m:
        return [f"{label}:batch_for_each_must_be_static_toset({raw!r})"]
    inner = m.group(1)
    if "${" in inner or "%{" in inner:
        return [f"{label}:dynamic_batch_for_each({raw!r})"]
    try:
        parsed = hcl2.loads("items = " + inner).get("items")
    except Exception:
        return [f"{label}:unparseable_batch_for_each({raw!r})"]
    if not isinstance(parsed, list) or not parsed:
        return [f"{label}:empty_or_invalid_batch_for_each({raw!r})"]
    errs: list[str] = []
    for item in parsed:
        if not isinstance(item, str):
            errs.append(f"{label}:non_string_batch_for_each_item({item!r})")
            continue
        val = str(hcl_unquote(item)).strip()
        if not val or "${" in val or val not in allowed:
            errs.append(f"{label}:disallowed_batch_for_each_item({val!r})")
    return errs


def _is_valid_kv_leaf(path_part: str) -> bool:
    if not path_part or not _SAFE_LEAF_RE.match(path_part):
        return False
    return all(seg not in {"", ".", ".."} for seg in path_part.split("/"))


def validate_vault_kv_secret_v2_mount(
    raw_mount: Any, label: str, *, is_plan: bool
) -> list[str]:
    if not isinstance(raw_mount, str) or not raw_mount.strip():
        return [f"{label}:invalid_vault_kv_mount({raw_mount!r})"]
    mount = str(hcl_unquote(raw_mount)).strip()
    if is_plan:
        return [] if mount == "kv" else [f"{label}:disallowed_vault_kv_mount({mount!r})"]
    if mount in {"kv", "${vault_mount.kv.path}"}:
        return []
    return [f"{label}:disallowed_vault_kv_mount({mount!r})"]


def validate_vault_kv_secret_v2_name(
    raw_name: Any,
    label: str,
    *,
    prod_apps: set[str],
    staging_apps: set[str],
    is_plan: bool,
    for_each: Any = None,
) -> list[str]:
    if not isinstance(raw_name, str) or not raw_name.strip():
        return [f"{label}:invalid_vault_kv_name({raw_name!r})"]
    name = str(hcl_unquote(raw_name)).strip()
    if (
        not name
        or "\\" in name
        or any(ord(ch) < 32 for ch in name)
        or name.startswith("/")
        or name.endswith("/")
        or "//" in name
        or ".." in name
        or "*" in name
        or "+" in name
    ):
        return [f"{label}:unsafe_vault_kv_name({name!r})"]

    if not is_plan:
        if name == "backup/production/${each.key}":
            return validate_static_batch_for_each(for_each, ALLOWED_BACKUP_HOSTS, label)
        if name == "ci/${each.key}/monitoring":
            return validate_static_batch_for_each(for_each, ALLOWED_CI_MONITORING_ENVS, label)
        if name == "${each.value.secret_path}":
            fe = str(hcl_unquote(for_each)).strip() if isinstance(for_each, str) else ""
            if fe in _ALLOWED_LOCAL_INSTANCE_SETS:
                return []
            return [f"{label}:vault_kv_secret_path_requires_local_instances({for_each!r})"]

    if "${" in name or "%{" in name:
        return [f"{label}:unexpected_interpolation_in_vault_kv_name({name!r})"]
    if not is_plan and for_each is not None:
        return [f"{label}:unexpected_for_each_on_literal_vault_kv_name({name!r})"]

    parts = name.split("/")
    if len(parts) == 3 and parts[0] == "backup" and parts[1] == "production":
        if parts[2] in ALLOWED_BACKUP_HOSTS:
            return []
        return [f"{label}:disallowed_vault_kv_backup_host({name!r})"]
    if len(parts) == 3 and parts[0] == "ci" and parts[2] == "monitoring":
        if parts[1] in ALLOWED_CI_MONITORING_ENVS:
            return []
        return [f"{label}:disallowed_vault_kv_monitoring_env({name!r})"]
    if len(parts) >= 3 and parts[1] in {"production", "staging"}:
        app, env = parts[0].lower(), parts[1]
        leaf = "/".join(parts[2:])
        allowed_apps = prod_apps if env == "production" else staging_apps
        if app in allowed_apps and _is_valid_kv_leaf(leaf):
            return []
    return [f"{label}:disallowed_vault_kv_name({name!r})"]


def validate_vault_kv_secret_v2_hcl(
    rel: str,
    lbl: str,
    body: dict[str, Any],
    *,
    prod_apps: set[str],
    staging_apps: set[str],
) -> list[str]:
    label = f"{rel}:{VAULT_KV_SECRET_V2_TYPE}.{lbl}"
    errs: list[str] = []
    if not rel.startswith("stacks/15-secrets/prod/"):
        errs.append(f"{label}:vault_kv_secret_v2_outside_15_secrets_prod")
    if not has_lifecycle_prevent_destroy(body):
        errs.append(f"{label}:missing_prevent_destroy")
    if body.get("data_json") is not None:
        errs.append(f"{label}:plaintext_data_json_leaks_to_state")
    if body.get("data") is not None:
        errs.append(f"{label}:plaintext_data_leaks_to_state")
    errs.extend(validate_vault_kv_secret_v2_mount(body.get("mount"), label, is_plan=False))
    errs.extend(
        validate_vault_kv_secret_v2_name(
            body.get("name"),
            label,
            prod_apps=prod_apps,
            staging_apps=staging_apps,
            is_plan=False,
            for_each=body.get("for_each"),
        )
    )
    return errs


def validate_vault_kv_secret_v2_plan_changes(
    plan_json: dict[str, Any],
) -> tuple[list[str], list[str]]:
    """Return (lock_errs, leak_errs) inspecting raw resource_changes incl. nested after_unknown."""
    lock_errs: list[str] = []
    leak_errs: list[str] = []
    for rc in plan_json.get("resource_changes") or ():
        if not isinstance(rc, dict) or rc.get("type") != VAULT_KV_SECRET_V2_TYPE:
            continue
        addr = str(rc.get("address") or f"{VAULT_KV_SECRET_V2_TYPE}.{rc.get('name')}")
        change = rc.get("change") if isinstance(rc.get("change"), dict) else {}
        actions = {str(a) for a in (change.get("actions") or ())}
        if actions & _DESTRUCTIVE_ACTIONS:
            lock_errs.append(f"{addr}:destructive_action_on_vault_kv_secret_v2({sorted(actions)})")
        after_unk = change.get("after_unknown")
        if isinstance(after_unk, dict):
            if bool(after_unk.get("data_json")):
                leak_errs.append(f"{addr}:vault_kv_secret_v2_data_json_leaks_to_state")
            if bool(after_unk.get("data")):
                leak_errs.append(f"{addr}:vault_kv_secret_v2_data_leaks_to_state")
        after = change.get("after")
        if isinstance(after, dict):
            if after.get("data_json") not in (None, ""):
                leak_errs.append(f"{addr}:vault_kv_secret_v2_data_json_leaks_to_state")
            if after.get("data") not in (None, {}, []):
                leak_errs.append(f"{addr}:vault_kv_secret_v2_data_leaks_to_state")
    return lock_errs, leak_errs


def validate_vault_kv_secret_v2_plan_resource(
    res: dict[str, Any],
    *,
    prod_apps: set[str],
    staging_apps: set[str],
) -> list[str]:
    addr = res["address"]
    vals = res["values"]
    unknown = res.get("unknown_keys") or frozenset()
    errs: list[str] = []
    if vals.get("data_json") not in (None, "") or "data_json" in unknown:
        errs.append(f"{addr}:vault_kv_secret_v2_data_json_leaks_to_state")
    if vals.get("data") not in (None, {}, []) or "data" in unknown:
        errs.append(f"{addr}:vault_kv_secret_v2_data_leaks_to_state")
    errs.extend(validate_vault_kv_secret_v2_mount(vals.get("mount"), addr, is_plan=True))
    errs.extend(
        validate_vault_kv_secret_v2_name(
            vals.get("name"), addr, prod_apps=prod_apps, staging_apps=staging_apps, is_plan=True
        )
    )
    return errs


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


def openbao_glob_overlaps(pat_a: str, pat_b: str) -> bool:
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

