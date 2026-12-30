"""Stage 1 extractors for modules/stack, Compose DB swap, RustFS/Docker, and tmpfs."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from formal.engine.laws import load_confirmed_laws
from formal.engine.paths import REPO_ROOT
from formal.engine.priors import version_in_capability_interval
from formal.model.extractors.common import iter_repo_text_files
from formal.model.extractors.env_deploy import _env_keys, _parse
from formal.model.extractors.env_sdk import load_sdk_contract
from formal.model.parsers import (
    extract_hcl_providers,
    extract_rustfs_image_tags,
    hcl_unquote,
    load_hcl_file,
    parse_mem_bytes,
    strict_yaml_load,
    walk_hcl_tokens,
)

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
_R015_SET_RE = re.compile(r"renders the `\d+`-key set \(([^)]+)\)")


def load_r015_ratified_sdk_keys() -> tuple[frozenset[str], list[str]]:
    """Parse the ratified R-015 SDK key set directly from formal/intent/confirmed.yaml."""
    law = next((entry for entry in load_confirmed_laws() if entry.get("id") == "R-015"), None)
    if law is None or not law.get("clauses"):
        return frozenset(), ["missing R-015 clause 0 in formal/intent/confirmed.yaml"]
    m = _R015_SET_RE.search(str(law["clauses"][0]))
    if m is None:
        return frozenset(), ["R-015 clause 0 missing ratified SDK key set parenthetical"]
    listed = re.findall(r"`([A-Z0-9_]+)`", m.group(1))
    expected_n = (law.get("params") or {}).get("sdk_contract_env_var_count")
    if len(listed) != expected_n:
        return (
            frozenset(),
            [f"R-015 clause 0 lists {len(listed)} keys, expected {expected_n}"],
        )
    return frozenset(listed), []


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
    has_sdk_source = (root / "services" / "canary").is_dir() or (
        root / "formal" / "pinned" / "env_sdk_pin.yaml"
    ).is_file()
    sdk, sdk_load_errs = load_sdk_contract(root if has_sdk_source else REPO_ROOT)
    if sdk is None and not sdk_load_errs:
        sdk, sdk_load_errs = load_sdk_contract(REPO_ROOT)
    if sdk is None and not sdk_load_errs:
        sdk_load_errs = ["vendored SDK contract unavailable"]
    parse_errs.extend(sdk_load_errs)
    ratified, r015_errs = load_r015_ratified_sdk_keys()
    parse_errs.extend(r015_errs)
    known = (set(sdk.fields) | set(sdk.shared_sensitive)) if sdk is not None else set()
    if sdk is not None and (unlisted := sorted(ratified - known)):
        parse_errs.append(f"R-015 ratified SDK keys missing from vendored schema: {unlisted}")
    must = set(ratified) | (
        {
            n
            for n, f in sdk.fields.items()
            if f["required"] or f["group"] == "runtime_identity"
        }
        if sdk is not None
        else set()
    )
    vars_tf = mod_dir / "variables.tf"
    required_tokens = set(must)
    if vars_tf.is_file() and not parse_errs:
        try:
            declared, _ = _env_keys(_parse(vars_tf), ("sdk_env",))
        except Exception as exc:
            parse_errs.append(f"{vars_tf.name}: HCL parse error: {exc}")
        else:
            if sdk is not None and (unknown := sorted(declared - known)):
                parse_errs.append(
                    f"variables.tf sdk_env declares unknown SDK keys: {unknown}"
                )
            if omitted := sorted(must - declared):
                parse_errs.append(
                    f"variables.tf sdk_env omits required SDK keys: {omitted}"
                )
            required_tokens |= declared
    missing = [
        t
        for t in sorted(required_tokens)
        if not re.search(rf"\b{re.escape(t)}\b", env_tok_text)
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

