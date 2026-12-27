"""Stage 1 four-layer environment-variable producer-consumer extractor and ratchets."""

from __future__ import annotations

import re
from collections.abc import Mapping, Sequence
from collections.abc import Set as AbstractSet
from datetime import UTC, date, datetime
from pathlib import Path
from typing import Any

from lib.formal.extractors.env_graph import extract_wf_secret_refs, load_live_env_keys

__all__ = [
    "compute_gh_env_key_diffs",
    "extract_env_var_report",
    "extract_wf_secret_refs",
    "validate_env_var_contracts",
]

# Ratchet ceilings (may only decrease as backlog items are cleaned up).
GH_ORPHAN_SECRET_CEILING = 0
WF_UNPOPULATED_SECRET_CEILING = 0
WF_FALLBACK_CEILING = 0
WORKER_UNWIRED_ENV_CEILING = 11
SIDECAR_ALIAS_CEILING = 0

_CANONICAL_TIERS = frozenset({"preview", "staging", "production"})
_ENV_JS_RE = re.compile(r"\benv\.([A-Z][A-Z0-9_]*)\b")
_CFG_ALIAS_RE = re.compile(
    r'cfg\.get\(\s*"([A-Z][A-Z0-9_]*)"\s*\)\s+or\s+cfg\.get\(\s*"([A-Z][A-Z0-9_]*)"\s*\)'
)
_REQ_COMPOSE_RE = re.compile(r"(?<!\$)\$\{([A-Z][A-Z0-9_]*):\?")
_SH_FALLBACK_RE = re.compile(r"""\$\{STATE_ENCRYPTION_KEY:-["']?\$(?:\{|[_A-Z])""")


def _extract_worker_boundary(root: Path) -> tuple[list[str], list[str]]:
    from lib.formal.parsers import extract_hcl_resources, hcl_unquote

    tf_path = root / "stacks" / "10-base" / "watchdog.tf"
    js_path = root / "services" / "watchdog" / "worker.js"
    if not (tf_path.is_file() and js_path.is_file()):
        return [], []
    items, _dups, err = extract_hcl_resources(tf_path, frozenset({"cloudflare_workers_script"}))
    if err:
        return [f"parse_error:{err}"], []
    tf_binds: set[str] = set()
    for _rtype, _rname, rbody in items:
        for b in rbody.get("bindings") or ():
            if isinstance(b, dict) and b.get("name"):
                tf_binds.add(str(hcl_unquote(b["name"])))
    js_env = set(_ENV_JS_RE.findall(js_path.read_text(encoding="utf-8")))
    return sorted(tf_binds - js_env), sorted(js_env - tf_binds)


def _extract_sidecar_and_compose(root: Path) -> tuple[list[str], list[str], list[str]]:
    aliases: list[str] = []
    ar_path = root / "services" / "otlp" / "alert_runner.py"
    if ar_path.is_file():
        for a, b in _CFG_ALIAS_RE.findall(ar_path.read_text(encoding="utf-8")):
            aliases.append(f"{a}|{b}")
    bad_tiers: list[str] = []
    missing_req: list[str] = []
    wrapper = root / ".github" / "actions" / "iac" / "run_iac_stack.sh"
    wrapper_txt = wrapper.read_text(encoding="utf-8") if wrapper.is_file() else ""
    for m in re.finditer(r'"ENVIRONMENT":\s*f?"([^"]+)"', wrapper_txt):
        if m.group(1) not in _CANONICAL_TIERS:
            bad_tiers.append(m.group(1))
    svc_dir = root / "services"
    if svc_dir.is_dir() and wrapper_txt:
        provided = set(re.findall(r'"([A-Z][A-Z0-9_]*)":', wrapper_txt))
        for app in ("rustfs", "canary"):
            cf = svc_dir / app / "compose.yaml"
            if not cf.is_file():
                continue
            for var in sorted(set(_REQ_COMPOSE_RE.findall(cf.read_text(encoding="utf-8")))):
                if var not in provided:
                    missing_req.append(f"{app}:{var}")
    return sorted(aliases), sorted(bad_tiers), sorted(missing_req)


def _extract_unseal_env_drift(root: Path) -> list[str]:
    pb = root / "hosts" / "dokploy00" / "playbook.yml"
    sh = root / "scripts" / "openbao_unseal.sh"
    if not (pb.is_file() and sh.is_file()):
        return []
    pb_txt = pb.read_text(encoding="utf-8")
    m = re.search(
        r"dest:\s*/etc/openbao/unseal\.env.*?content:\s*\|\n(.*?)\n\s*notify:",
        pb_txt,
        re.S,
    )
    if not m:
        return []
    written = set(re.findall(r"^\s*([A-Z][A-Z0-9_]*)=", m.group(1), re.M))
    consumed = set(re.findall(r"\b([A-Z][A-Z0-9_]*)\b", sh.read_text(encoding="utf-8")))
    return sorted(written - consumed)


def compute_gh_env_key_diffs(
    env_key_names: Mapping[str, Sequence[str]],
    wf_ref_names: Mapping[str, AbstractSet[str]],
) -> tuple[list[str], list[str]]:
    """Return sorted (gh_env_orphans, wf_unpopulated_secrets) across GitHub environments."""
    orphans = sorted(
        f"{env}:{name}"
        for env, names in env_key_names.items()
        for name in set(names) - set(wf_ref_names.get(env, ()))
    )
    unpopulated = sorted(
        f"{env}:{name}"
        for env, rnames in wf_ref_names.items()
        if env in env_key_names or env == "<repo_unscoped>"
        for name in set(rnames) - set(env_key_names.get(env, ()))
    )
    return orphans, unpopulated


def extract_env_var_report(root: Path, *, as_of: date | None = None) -> dict[str, Any]:
    """Return structured 4-layer env-var producer-consumer counts and backlog items."""
    ref_day = as_of or datetime.now(UTC).date()
    wf_dir = root / ".github" / "workflows"
    by_env, wf_fallbacks = extract_wf_secret_refs(wf_dir)
    wrapper = root / ".github" / "actions" / "iac" / "run_iac_stack.sh"
    if wrapper.is_file() and _SH_FALLBACK_RE.search(wrapper.read_text(encoding="utf-8")):
        wf_fallbacks = sorted([*wf_fallbacks, "run_iac_stack.sh:STATE_ENCRYPTION_KEY"])
    dead_binds, unwired_env = _extract_worker_boundary(root)
    sidecar_aliases, bad_tiers, missing_req = _extract_sidecar_and_compose(root)
    unseal_drift = _extract_unseal_env_drift(root)
    gh_secrets, fresh, ek_errs = load_live_env_keys(root, ref_day)
    if wf_dir.is_dir() and gh_secrets:
        gh_env_orphans, wf_unpopulated = compute_gh_env_key_diffs(gh_secrets, by_env)
    else:
        gh_env_orphans = []
        wf_unpopulated = []
    return {
        "wf_envs": {k: sorted(v) for k, v in sorted(by_env.items())},
        "wf_fallbacks": wf_fallbacks,
        "live_env_keys_fresh": fresh,
        "live_env_keys_errors": ek_errs,
        "gh_env_orphans": gh_env_orphans,
        "wf_unpopulated_secrets": wf_unpopulated,
        "dead_worker_bindings": dead_binds,
        "unwired_worker_env": unwired_env,
        "sidecar_aliases": sidecar_aliases,
        "invalid_environment_tiers": bad_tiers,
        "missing_compose_required_env": missing_req,
        "unseal_env_drift": unseal_drift,
    }


def validate_env_var_contracts(root: Path, *, as_of: date | None = None) -> list[str]:
    """Check all 4 env-var boundaries against strict invariants and current ratchets."""
    rep = extract_env_var_report(root, as_of=as_of)
    errs: list[str] = list(rep["live_env_keys_errors"])
    if rep["dead_worker_bindings"]:
        errs.append(f"dead_worker_bindings={rep['dead_worker_bindings']}")
    if len(rep["unwired_worker_env"]) > WORKER_UNWIRED_ENV_CEILING:
        errs.append(
            f"unwired_worker_env={len(rep['unwired_worker_env'])}>{WORKER_UNWIRED_ENV_CEILING}"
        )
    if len(rep["sidecar_aliases"]) > SIDECAR_ALIAS_CEILING:
        errs.append(f"sidecar_aliases={len(rep['sidecar_aliases'])}>{SIDECAR_ALIAS_CEILING}")
    if rep["invalid_environment_tiers"]:
        errs.append(f"invalid_environment_tiers={rep['invalid_environment_tiers']}")
    if rep["missing_compose_required_env"]:
        errs.append(f"missing_compose_required_env={rep['missing_compose_required_env']}")
    if rep["unseal_env_drift"]:
        errs.append(f"unseal_env_drift={rep['unseal_env_drift']}")
    if len(rep["wf_fallbacks"]) > WF_FALLBACK_CEILING:
        errs.append(f"wf_fallbacks={len(rep['wf_fallbacks'])}>{WF_FALLBACK_CEILING}")
    if len(rep["gh_env_orphans"]) > GH_ORPHAN_SECRET_CEILING:
        errs.append(f"gh_env_orphans={len(rep['gh_env_orphans'])}>{GH_ORPHAN_SECRET_CEILING}")
    if len(rep["wf_unpopulated_secrets"]) > WF_UNPOPULATED_SECRET_CEILING:
        errs.append(
            "wf_unpopulated_secrets="
            f"{len(rep['wf_unpopulated_secrets'])}>{WF_UNPOPULATED_SECRET_CEILING}"
        )
    return errs
