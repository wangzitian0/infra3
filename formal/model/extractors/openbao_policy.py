"""Stage 1 OpenBao policy HCL parser, NFA glob overlap checker, and 15-secrets audit."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

import hcl2

from formal.engine.paths import FACTS_PATH, REPO_ROOT, load_facts
from formal.model.extractors.openbao_kv import (
    ALLOWED_BACKUP_HOSTS as _OPENBAO_ALLOWED_BACKUP_HOSTS,
)
from formal.model.extractors.openbao_kv import (
    ALLOWED_CI_MONITORING_ENVS as _OPENBAO_ALLOWED_CI_MONITORING_ENVS,
)
from formal.model.extractors.openbao_kv import (
    VAULT_KV_SECRET_V2_TYPE,
    validate_static_batch_for_each,
)
from formal.model.extractors.openbao_kv import (
    openbao_glob_overlaps as _openbao_glob_overlaps,
)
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
        VAULT_KV_SECRET_V2_TYPE,
    }
)
_OPENBAO_VALID_CAPS = frozenset(
    {"create", "read", "update", "delete", "list", "patch", "sudo", "deny"}
)
_OPENBAO_ALLOWED_PATH_KEYS = frozenset({"capabilities", "__comments__", "__is_block__"})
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
_OPENBAO_SNAPSHOT_ALLOWED_PATH = "sys/storage/raft/snapshot"
_SNAPSHOT_TRIGGER_ALLOWED_ACL_PATHS = frozenset({"sys/policies/acl", "sys/policies/acl/*"})
_SNAPSHOT_TRIGGER_ALLOWED_KV_METADATA_RE = re.compile(r"^kv/metadata/.+$")
_BATCH_ROLE_KINDS = frozenset(
    {"raft_snapshot", "snapshot_trigger", "prod_backup", "ci_monitoring"}
)
_HEREDOC_CHUNK_RE = re.compile(r"<<-?([A-Za-z_][A-Za-z0-9_]*)\n(.*?)\n\s*\1", re.DOTALL)


def _strip_hcl_heredoc(raw: str) -> str:
    s = str(hcl_unquote(raw)).strip()
    m = re.match(r"^<<-?([A-Za-z_][A-Za-z0-9_]*)\n(.*)\n\s*\1\Z", s, re.DOTALL)
    return m.group(2) if m else s


def _normalize_openbao_policy_hcl(
    raw: str, *, is_prod_app: bool = False, role_kind: str | None = None
) -> str:
    sample_sp = (
        "__template_app__/production/secret" if is_prod_app else "__template_app__/staging/secret"
    )
    out = (
        raw.replace("${vault_mount.kv.path}", "kv")
        .replace("${vault_auth_backend.approle.path}", "approle")
        .replace("${sp}", sample_sp)
    )
    if role_kind == "prod_backup":
        out = out.replace("${each.key}", "__template_host__")
    elif role_kind == "ci_monitoring":
        out = out.replace("${each.key}", "__template_env__")
    return out


def _extract_hcl_policy_source(
    raw_policy: str, label: str, *, is_prod_app: bool, allow_hcl_expr: bool, role_kind: str | None
) -> tuple[str | None, list[str]]:
    raw_str = str(hcl_unquote(raw_policy)).strip()
    if not allow_hcl_expr:
        if "${" in raw_str or raw_str.startswith("<<"):
            return None, [f"{label}:unexpected_unexpanded_hcl_template_in_plan"]
        return raw_str, []
    single = _strip_hcl_heredoc(raw_str)
    if single != raw_str or not (raw_str.startswith("${") and raw_str.endswith("}")):
        return (
            _normalize_openbao_policy_hcl(single, is_prod_app=is_prod_app, role_kind=role_kind),
            [],
        )
    inner_expr = raw_str[2:-1].strip()
    chunks = [m.group(2) for m in _HEREDOC_CHUNK_RE.finditer(inner_expr)]
    if not chunks:
        return None, [f"{label}:unparseable_policy_expression"]
    if re.search(r"\bpath\b|[{}]", _HEREDOC_CHUNK_RE.sub("", inner_expr)):
        return None, [f"{label}:unexpected_policy_tokens_outside_heredoc"]
    joined = "\n\n".join(chunks)
    return _normalize_openbao_policy_hcl(joined, is_prod_app=is_prod_app, role_kind=role_kind), []


def _parse_openbao_policy_rules(
    raw_policy: Any,
    label: str,
    *,
    is_prod_app: bool = False,
    allow_hcl_expr: bool = True,
    role_kind: str | None = None,
) -> tuple[dict[str, set[str]], set[str], list[str]]:
    if not isinstance(raw_policy, str) or not raw_policy.strip():
        return {}, set(), [f"{label}:non_string_policy"]
    source, src_errs = _extract_hcl_policy_source(
        raw_policy,
        label,
        is_prod_app=is_prod_app,
        allow_hcl_expr=allow_hcl_expr,
        role_kind=role_kind,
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
    parse_errs: list[str] = []
    for block in path_blocks:
        if not isinstance(block, dict):
            continue
        for raw_path, body in block.items():
            if raw_path.startswith("__") or not isinstance(body, dict):
                continue
            pkey = str(hcl_unquote(raw_path))
            if "\\" in pkey or any(ord(ch) < 32 for ch in pkey):
                parse_errs.append(f"{label}:forbidden_escape_or_control_char({pkey!r})")
                continue
            extra_keys = sorted(set(body.keys()) - _OPENBAO_ALLOWED_PATH_KEYS)
            if extra_keys:
                parse_errs.append(f"{label}:unexpected_path_directives({pkey}:{extra_keys})")
                continue
            raw_caps = body.get("capabilities")
            if not isinstance(raw_caps, list) or not raw_caps or not all(
                isinstance(c, str) for c in raw_caps
            ):
                parse_errs.append(f"{label}:invalid_capabilities({pkey}:{raw_caps!r})")
                continue
            caps = {str(hcl_unquote(c)).strip().lower() for c in raw_caps}
            if not (caps <= _OPENBAO_VALID_CAPS):
                parse_errs.append(f"{label}:invalid_capabilities({pkey}:{raw_caps!r})")
                continue
            merged.setdefault(pkey, set()).update(caps)
            if caps != {"deny"}:
                tainted_non_deny.add(pkey)
    pure_denies = {p for p in merged if p not in tainted_non_deny and merged[p] == {"deny"}}
    return merged, pure_denies, parse_errs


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


_FIXED_ROLES = (
    ("infra3-ci-nonprod", "ci_nonprod", frozenset({"", "ci_nonprod"})),
    (
        "infra3-openbao-snapshot",
        "raft_snapshot",
        frozenset({"", "openbao_snapshot", "raft_snapshot"}),
    ),
    ("infra3-snapshot-trigger", "snapshot_trigger", frozenset({"", "snapshot_trigger"})),
)
_BATCH_SCOPED_SPECS = (
    (
        "infra3-backup-production-",
        "",
        "prod_backup",
        "__template_host__",
        _OPENBAO_ALLOWED_BACKUP_HOSTS,
        frozenset({"prod_backups", "backup_hosts"}),
        "backup_",
    ),
    (
        "infra3-ci-",
        "-monitoring",
        "ci_monitoring",
        "__template_env__",
        _OPENBAO_ALLOWED_CI_MONITORING_ENVS,
        frozenset({"ci_monitoring"}),
        "ci_",
    ),
)


def _classify_openbao_role(
    name_low: str,
    lbl_low: str,
    prod_apps: set[str],
    staging_apps: set[str],
    *,
    is_plan: bool,
) -> tuple[str | None, str | None, set[str] | None]:
    """Classify an OpenBao policy or AppRole name/label into (kind, target, expected_policies)."""
    if is_plan and "${" in name_low:
        return None, None, None
    for fixed_name, kind, allowed_lbls in _FIXED_ROLES:
        if name_low == fixed_name and lbl_low in allowed_lbls:
            if is_plan or not lbl_low:
                return kind, None, {name_low}
            return kind, None, {name_low, f"${{vault_policy.{lbl_low}.name}}"}
    for prefix, allowed_lbl, kind, apps in (
        ("infra3-production-", "prod_apps", "prod_app", prod_apps),
        ("infra3-staging-", "staging_apps", "staging_app", staging_apps),
    ):
        if lbl_low in {"", allowed_lbl} and name_low.startswith(prefix):
            app = name_low.removeprefix(prefix)
            if not is_plan and app == "${each.value.app}":
                return kind, "__template_app__", {f"${{vault_policy.{allowed_lbl}[each.key].name}}"}
            return (kind, app, {f"{prefix}{app}"}) if app in apps else (None, None, None)
    for prefix, suffix, kind, tmpl_target, allowed, map_lbls, lbl_prefix in _BATCH_SCOPED_SPECS:
        if name_low.startswith(prefix) and name_low.endswith(suffix):
            part = name_low.removeprefix(prefix).removesuffix(suffix)
            if not is_plan and part == "${each.key}" and lbl_low in map_lbls:
                return kind, tmpl_target, {f"${{vault_policy.{lbl_low}[each.key].name}}"}
            single_lbl = f"{lbl_prefix}{part}{suffix.replace('-', '_')}"
            if part in allowed and lbl_low in {"", *map_lbls, single_lbl}:
                if is_plan or not lbl_low:
                    return kind, part, {name_low}
                ref = f'["{part}"]' if lbl_low in map_lbls else ""
                return kind, part, {name_low, f"${{vault_policy.{lbl_low}{ref}.name}}"}
    return None, None, None


def _validate_batch_for_each(
    role_kind: str | None,
    expected_target: str | None,
    for_each: Any,
    label: str,
    *,
    is_plan: bool,
) -> list[str]:
    if is_plan or role_kind not in {"prod_backup", "ci_monitoring"}:
        return []
    if expected_target in {"__template_host__", "__template_env__"}:
        allowed = (
            _OPENBAO_ALLOWED_BACKUP_HOSTS
            if role_kind == "prod_backup"
            else _OPENBAO_ALLOWED_CI_MONITORING_ENVS
        )
        return validate_static_batch_for_each(for_each, allowed, label)
    if for_each is not None:
        return [f"{label}:unexpected_for_each_on_literal_role"]
    return []


def validate_openbao_policy_least_privilege(
    policy_name: str,
    raw_policy: Any,
    label: str,
    resource_lbl: str = "",
    *,
    facts: dict[str, Any] | None = None,
    is_plan: bool = False,
    for_each: Any = None,
) -> list[str]:
    """Validate an OpenBao policy (HCL template or planned JSON) against least-privilege bounds."""
    prod_apps, staging_apps = _known_secret_apps_by_env(facts)
    name_low = str(hcl_unquote(policy_name)).strip().lower()
    lbl_low = resource_lbl.strip().lower()
    role_kind, expected_target, _ = _classify_openbao_role(
        name_low, lbl_low, prod_apps, staging_apps, is_plan=is_plan
    )

    is_prod_app = role_kind == "prod_app"
    rules, pure_denies, errs = _parse_openbao_policy_rules(
        raw_policy,
        label,
        is_prod_app=is_prod_app,
        allow_hcl_expr=not is_plan,
        role_kind=role_kind,
    )
    if role_kind is None:
        errs.append(f"{label}:unauthorized_vault_policy({lbl_low}:{name_low})")
    errs.extend(
        _validate_batch_for_each(role_kind, expected_target, for_each, label, is_plan=is_plan)
    )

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
            elif expected_target and pkey.split("/")[2].lower() != expected_target:
                errs.append(f"{label}:cross_app_prod_grant({pkey}!=app:{expected_target})")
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
            elif expected_target and pkey.split("/")[2].lower() != expected_target:
                errs.append(f"{label}:cross_app_staging_grant({pkey}!=app:{expected_target})")
        elif role_kind == "raft_snapshot":
            if _openbao_glob_overlaps(pkey, "kv/data/*") or ".." in pkey.split("/"):
                errs.append(f"{label}:snapshot_policy_covers_kv_data({pkey}:{sorted(non_deny)})")
            if pkey != _OPENBAO_SNAPSHOT_ALLOWED_PATH or not (non_deny <= {"read"}):
                errs.append(f"{label}:disallowed_snapshot_grant({pkey}:{sorted(non_deny)})")
        elif role_kind == "snapshot_trigger":
            has_dotdot = ".." in pkey.split("/")
            hits_kv_data = _openbao_glob_overlaps(pkey, "kv/data/*")
            if hits_kv_data or has_dotdot:
                errs.append(f"{label}:snapshot_trigger_covers_kv_data({pkey}:{sorted(non_deny)})")
            ok_meta = (
                not has_dotdot
                and not hits_kv_data
                and bool(_SNAPSHOT_TRIGGER_ALLOWED_KV_METADATA_RE.match(pkey))
                and non_deny <= _OPENBAO_READONLY_CAPS
            )
            ok_acl = (
                pkey in _SNAPSHOT_TRIGGER_ALLOWED_ACL_PATHS and non_deny <= _OPENBAO_READONLY_CAPS
            )
            if not (ok_meta or ok_acl):
                errs.append(
                    f"{label}:disallowed_snapshot_trigger_grant({pkey}:{sorted(non_deny)})"
                )
        elif role_kind == "prod_backup":
            expected_path = f"kv/data/backup/production/{expected_target}"
            if pkey != expected_path or not (non_deny <= {"read"}):
                errs.append(f"{label}:disallowed_prod_backup_grant({pkey}:{sorted(non_deny)})")
        elif role_kind == "ci_monitoring":
            expected_path = f"kv/data/ci/{expected_target}/monitoring"
            if pkey != expected_path or not (non_deny <= {"read"}):
                errs.append(f"{label}:disallowed_ci_monitoring_grant({pkey}:{sorted(non_deny)})")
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
    token_type: Any = None,
    for_each: Any = None,
) -> list[str]:
    """Verify AppRole role_name, token_policies, and token_type enforce strict 1:1 scoping."""
    prod_apps, staging_apps = _known_secret_apps_by_env(facts)
    rname = str(hcl_unquote(role_name)).strip().lower() if isinstance(role_name, str) else ""
    lbl_low = resource_lbl.strip().lower()
    if not rname or (is_plan and "${" in rname):
        return [f"{label}:invalid_approle_name"]

    role_kind, expected_target, expected_policies = _classify_openbao_role(
        rname, lbl_low, prod_apps, staging_apps, is_plan=is_plan
    )
    if expected_policies is None:
        return [f"{label}:unauthorized_approle({lbl_low}:{rname})"]

    errs = _validate_batch_for_each(role_kind, expected_target, for_each, label, is_plan=is_plan)
    if role_kind in _BATCH_ROLE_KINDS:
        norm_tt = (
            str(hcl_unquote(token_type)).strip().lower() if isinstance(token_type, str) else ""
        )
        if norm_tt != "batch":
            errs.append(f"{label}:requires_batch_token_type({norm_tt or 'unset'})")
    if not isinstance(token_policies, list) or not token_policies:
        errs.append(f"{label}:missing_token_policies")
        return errs
    norm_tp = [str(hcl_unquote(p)).strip().lower() for p in token_policies]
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
                            for_each=body.get("for_each"),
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
                            token_type=body.get("token_type"),
                            for_each=body.get("for_each"),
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

