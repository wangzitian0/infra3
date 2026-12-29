"""Stage 1 OpenBao policy HCL parser, NFA glob overlap checker, and 15-secrets audit."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

import hcl2

from formal.engine.paths import FACTS_PATH, REPO_ROOT, load_facts
from formal.model.parsers import (
    extract_hcl_resources,
    hcl_unquote,
    load_hcl_file,
    walk_hcl_tokens,
)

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


def extract_staging_secret_escalation_errors(
    root: Path, *, facts: dict[str, Any] | None = None
) -> list[str]:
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
                            name_val,
                            body.get("policy"),
                            f"{rel}:{lbl}",
                            lbl,
                            facts=facts,
                            is_plan=False,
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
                            facts=facts,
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

