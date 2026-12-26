"""Shared helpers for OpenTofu `tofu show -json` plan IR extractors."""

from __future__ import annotations

from typing import Any

from lib.formal.extractors.infra_hcl import validate_access_policies
from lib.formal.ir_inventory import RepoIR
from lib.formal.parsers import strict_yaml_load

__all__ = [
    "check_plan_access",
    "extract_compose_service_env_keys",
    "extract_dokploy_compose_payload",
    "is_persistent_vm",
    "iter_active_plan_resources",
    "seed_plan_module_facts",
]


def _iter_planned_resources(plan_json: dict[str, Any]) -> list[dict[str, Any]]:
    root_mod = ((plan_json.get("planned_values") or {}).get("root_module")) or {}
    out: list[dict[str, Any]] = []

    def _walk(mod: dict[str, Any]) -> None:
        for res in mod.get("resources") or ():
            if isinstance(res, dict):
                out.append(res)
        for child in mod.get("child_modules") or ():
            if isinstance(child, dict):
                _walk(child)

    if isinstance(root_mod, dict):
        _walk(root_mod)
    return out


def iter_active_plan_resources(plan_json: dict[str, Any]) -> list[dict[str, Any]]:
    """Collect post-plan resource snapshots without ever echoing sensitive attribute values."""
    by_addr: dict[str, dict[str, Any]] = {}
    for res in _iter_planned_resources(plan_json):
        addr = str(res.get("address") or f"{res.get('type')}.{res.get('name')}")
        by_addr[addr] = {
            "address": addr,
            "type": str(res.get("type") or ""),
            "name": str(res.get("name") or ""),
            "index": res.get("index"),
            "values": res.get("values") if isinstance(res.get("values"), dict) else {},
        }
    for rc in plan_json.get("resource_changes") or ():
        if not isinstance(rc, dict):
            continue
        change = rc.get("change") if isinstance(rc.get("change"), dict) else {}
        actions = {str(a) for a in (change.get("actions") or ())}
        addr = str(rc.get("address") or f"{rc.get('type')}.{rc.get('name')}")
        if actions in ({"delete"}, {"forget"}):
            by_addr.pop(addr, None)
            continue
        after = change.get("after")
        if actions & {"create", "update"}:
            vals = dict(after) if isinstance(after, dict) else {}
            unknown_keys: set[str] = set()
            after_unk = change.get("after_unknown")
            if isinstance(after_unk, dict):
                for uk, uflag in after_unk.items():
                    if uflag is True:
                        vals.pop(uk, None)
                        unknown_keys.add(str(uk))
            by_addr[addr] = {
                "address": addr,
                "type": str(rc.get("type") or ""),
                "name": str(rc.get("name") or ""),
                "index": rc.get("index"),
                "values": vals,
                "unknown_keys": unknown_keys,
            }
        elif isinstance(after, dict) and addr not in by_addr:
            by_addr[addr] = {
                "address": addr,
                "type": str(rc.get("type") or ""),
                "name": str(rc.get("name") or ""),
                "index": rc.get("index"),
                "values": dict(after),
            }
    return list(by_addr.values())


def is_persistent_vm(res: dict[str, Any], facts: dict[str, Any]) -> bool:
    machines = facts.get("machines") or {}
    vals = res.get("values") or {}
    vm_name = str(vals.get("name") or res.get("index") or res.get("name") or "")
    if vm_name in machines:
        return bool(machines[vm_name].get("keep"))
    return res.get("name") != "disposable"


def extract_dokploy_compose_payload(
    addr: str, vals: dict[str, Any], *, unknown_keys: set[str] | frozenset[str] = frozenset()
) -> tuple[dict[str, str], str, list[str]]:
    """Parse real dokploy_compose (env map + raw.compose_file single block), failing closed."""
    errs: list[str] = []
    if "compose_file_content" in vals:
        errs.append(f"{addr}:unsupported_compose_file_content_attribute")
    compose_blob = ""
    raw = vals.get("raw")
    has_alt_src = any(
        isinstance(vals.get(k), dict) and bool(vals[k])
        for k in ("git", "github", "gitlab", "gitea", "bitbucket")
    )
    if has_alt_src:
        errs.append(f"{addr}:unsupported_dokploy_compose_source")
    if isinstance(raw, dict):
        cf = raw.get("compose_file")
        if isinstance(cf, str) and cf.strip():
            compose_blob = cf
        else:
            errs.append(f"{addr}:missing_or_empty_raw_compose_file")
    else:
        errs.append(f"{addr}:missing_or_invalid_raw_block")

    raw_env = vals.get("env")
    env_map: dict[str, str] = {}
    if "env" in unknown_keys:
        errs.append(f"{addr}:unknown_env_map")
    elif raw_env is None:
        env_map = {}
    elif isinstance(raw_env, dict) and all(
        isinstance(k, str) and (v is None or isinstance(v, str)) for k, v in raw_env.items()
    ):
        env_map = {k: ("" if v is None else v) for k, v in raw_env.items()}
    else:
        errs.append(f"{addr}:invalid_env_map_type({type(raw_env).__name__})")
    return env_map, compose_blob, errs


def extract_compose_service_env_keys(
    addr: str, compose_blob: str, errs: list[str]
) -> set[str]:
    """Return all YAML service environment keys declared in a compose file."""
    if not compose_blob.strip():
        return set()
    try:
        doc = strict_yaml_load(compose_blob, addr, errs)
    except Exception as exc:
        errs.append(f"{addr}:invalid_compose_yaml({type(exc).__name__})")
        return set()
    if not isinstance(doc, dict):
        errs.append(f"{addr}:invalid_compose_yaml_root")
        return set()
    services = doc.get("services")
    if not isinstance(services, dict):
        return set()
    keys: set[str] = set()
    for svc in services.values():
        if not isinstance(svc, dict):
            continue
        env = svc.get("environment")
        if isinstance(env, dict):
            keys.update(str(k) for k in env)
        elif isinstance(env, list):
            for item in env:
                if isinstance(item, str) and item.strip():
                    keys.add(item.split("=", 1)[0].strip())
    return keys


def seed_plan_module_facts(
    ir: RepoIR,
    norm_stack: str,
    active: list[dict[str, Any]],
    encap_errs: list[str],
    *,
    compose_bodies: list[str] | None = None,
) -> None:
    """Derive plan-level module partition, encapsulation, and inline-config booleans."""
    from lib.engine.modules import load_modules, resolve_path_owner

    mods = load_modules()
    owner, _winners = resolve_path_owner(f"{norm_stack}/", mods)
    b = ir.scalar_bindings
    bad_inline = False
    if compose_bodies is not None:
        bad_inline = any("/etc/dokploy/configs/" in body for body in compose_bodies)
    else:
        for res in active:
            if res["type"] == "dokploy_compose":
                _env_map, body, schema_errs = extract_dokploy_compose_payload(
                    res["address"],
                    res["values"] or {},
                    unknown_keys=res.get("unknown_keys") or frozenset(),
                )
                encap_errs.extend(schema_errs)
                if "/etc/dokploy/configs/" in body:
                    bad_inline = True
    b["module_partition_clean"] = owner is not None
    b["module_encapsulation_clean"] = not encap_errs
    b["sidecar_configs_inlined_in_compose"] = not bad_inline


def check_plan_access(res: dict[str, Any], bad_access: list[str]) -> None:
    rt, vals = res["type"], res["values"]
    if "access" not in rt or rt.endswith("_service_token"):
        return
    standalone = rt.endswith("_policy")
    targets: list[str] = []
    if not standalone:
        for k in ("domain", "path"):
            if isinstance(vals.get(k), str):
                targets.append(vals[k])
        for s in vals.get("self_hosted_domains") or ():
            if isinstance(s, str):
                targets.append(s)
        for d in vals.get("destinations") or ():
            if (
                isinstance(d, dict)
                and isinstance(d.get("uri"), str)
                and d["uri"].strip()
                and not (set(d) - {"type", "uri"})
            ):
                targets.append(d["uri"])
            else:
                targets.append("<non_uri_destination>")
    bad_access.extend(
        validate_access_policies(
            res["address"],
            is_standalone_policy=standalone,
            app_targets=targets,
            raw_policies=vals if standalone else vals.get("policies"),
            allow_hcl_expr=False,
        )
    )
