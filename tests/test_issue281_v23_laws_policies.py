"""Unit and contract tests for Issue #281 Slices 1 & 2 (v2.3 laws, priors, OpenBao batch roles)."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

import pytest
import yaml

from formal.engine.paths import FACTS_PATH, PRIORS_PATH, REPO_ROOT, load_facts
from formal.engine.priors import load_priors
from formal.model.extractors.infra_hcl import (
    STATEFUL_PROTECTED_RESOURCE_TYPES,
    STATELESS_RESOURCE_TYPES,
    extract_stack_deletion_protection_errors,
)
from formal.model.extractors.openbao_policy import (
    extract_staging_secret_escalation_errors,
    validate_openbao_approle_least_privilege,
    validate_openbao_policy_least_privilege,
)
from formal.model.extractors.plan_stacks import extract_secrets_plan_ir
from formal.model.ir_inventory import RepoIR


def _facts() -> dict[str, Any]:
    return load_facts(FACTS_PATH)


def test_raft_snapshot_role_and_policy_least_privilege() -> None:
    facts = _facts()
    ok_policy = """
    path "sys/storage/raft/snapshot" {
      capabilities = ["read"]
    }
    path "kv/data/*" {
      capabilities = ["deny"]
    }
    """
    assert (
        validate_openbao_policy_least_privilege(
            "infra3-openbao-snapshot",
            ok_policy,
            "snap",
            "openbao_snapshot",
            facts=facts,
            is_plan=True,
        )
        == []
    )
    assert (
        validate_openbao_approle_least_privilege(
            "infra3-openbao-snapshot",
            ["infra3-openbao-snapshot"],
            None,
            "snap_role",
            "openbao_snapshot",
            facts=facts,
            is_plan=True,
            token_type="batch",
        )
        == []
    )
    # Reject service or unset token_type.
    for bad_tt in ("service", None, ""):
        errs = validate_openbao_approle_least_privilege(
            "infra3-openbao-snapshot",
            ["infra3-openbao-snapshot"],
            None,
            "snap_role",
            "openbao_snapshot",
            facts=facts,
            is_plan=True,
            token_type=bad_tt,
        )
        assert any("requires_batch_token_type" in e for e in errs), (bad_tt, errs)
    # Reject kv/data/* read and mutating/list snapshot caps.
    for bad_policy in (
        'path "kv/data/*" { capabilities = ["read"] }',
        'path "kv/data/canary/production/app" { capabilities = ["read"] }',
        'path "sys/storage/raft/snapshot" { capabilities = ["read", "list"] }',
        'path "sys/storage/raft/snapshot" { capabilities = ["read", "update"] }',
    ):
        errs = validate_openbao_policy_least_privilege(
            "infra3-openbao-snapshot",
            bad_policy,
            "snap",
            "openbao_snapshot",
            facts=facts,
            is_plan=True,
        )
        assert errs, bad_policy


def test_snapshot_trigger_role_and_policy_least_privilege() -> None:
    facts = _facts()
    ok_policy = """
    path "kv/metadata/*" {
      capabilities = ["read", "list"]
    }
    path "sys/policies/acl" {
      capabilities = ["list"]
    }
    path "sys/policies/acl/*" {
      capabilities = ["read", "list"]
    }
    """
    assert (
        validate_openbao_policy_least_privilege(
            "infra3-snapshot-trigger",
            ok_policy,
            "trig",
            "snapshot_trigger",
            facts=facts,
            is_plan=True,
        )
        == []
    )
    assert (
        validate_openbao_approle_least_privilege(
            "infra3-snapshot-trigger",
            ["infra3-snapshot-trigger"],
            None,
            "trig_role",
            "snapshot_trigger",
            facts=facts,
            is_plan=True,
            token_type="batch",
        )
        == []
    )
    errs_tt = validate_openbao_approle_least_privilege(
        "infra3-snapshot-trigger",
        ["infra3-snapshot-trigger"],
        None,
        "trig_role",
        "snapshot_trigger",
        facts=facts,
        is_plan=True,
        token_type="service",
    )
    assert any("requires_batch_token_type" in e for e in errs_tt), errs_tt
    for bad_policy in (
        'path "kv/data/*" { capabilities = ["read"] }',
        'path "kv/*" { capabilities = ["read", "list"] }',
        'path "kv/metadata/../data/secret" { capabilities = ["read"] }',
        'path "kv/metadata/*" { capabilities = ["read", "update"] }',
        'path "sys/policies/*" { capabilities = ["read", "list"] }',
        'path "sys/policies/acl/*" { capabilities = ["create", "read"] }',
    ):
        errs = validate_openbao_policy_least_privilege(
            "infra3-snapshot-trigger",
            bad_policy,
            "trig",
            "snapshot_trigger",
            facts=facts,
            is_plan=True,
        )
        assert errs, bad_policy


@pytest.mark.parametrize("host", ("dokploy00", "data00", "prod00"))
def test_prod_backup_role_and_policy_least_privilege(host: str) -> None:
    facts = _facts()
    pname = f"infra3-backup-production-{host}"
    ok_policy = f'path "kv/data/backup/production/{host}" {{ capabilities = ["read"] }}'
    assert (
        validate_openbao_policy_least_privilege(
            pname, ok_policy, "bkp", "prod_backups", facts=facts, is_plan=True
        )
        == []
    )
    assert (
        validate_openbao_approle_least_privilege(
            pname,
            [pname],
            None,
            "bkp_role",
            "prod_backups",
            facts=facts,
            is_plan=True,
            token_type="batch",
        )
        == []
    )
    assert any(
        "requires_batch_token_type" in e
        for e in validate_openbao_approle_least_privilege(
            pname,
            [pname],
            None,
            "bkp_role",
            "prod_backups",
            facts=facts,
            is_plan=True,
            token_type="service",
        )
    )
    for bad_cap in ("update", "create", "delete", "patch", "sudo", "list"):
        errs = validate_openbao_policy_least_privilege(
            pname,
            f'path "kv/data/backup/production/{host}" {{ capabilities = ["read", "{bad_cap}"] }}',
            "bkp",
            "prod_backups",
            facts=facts,
            is_plan=True,
        )
        assert errs, (host, bad_cap)
    other_host = "data00" if host != "data00" else "prod00"
    assert validate_openbao_policy_least_privilege(
        pname,
        f'path "kv/data/backup/production/{other_host}" {{ capabilities = ["read"] }}',
        "bkp",
        "prod_backups",
        facts=facts,
        is_plan=True,
    )
    assert validate_openbao_policy_least_privilege(
        "infra3-backup-production-ubuntu100",
        'path "kv/data/backup/production/ubuntu100" { capabilities = ["read"] }',
        "bkp",
        "prod_backups",
        facts=facts,
        is_plan=True,
    )


@pytest.mark.parametrize("env", ("staging", "production"))
def test_ci_monitoring_acceptance_role_and_policy_least_privilege(env: str) -> None:
    facts = _facts()
    pname = f"infra3-ci-{env}-monitoring"
    ok_policy = f'path "kv/data/ci/{env}/monitoring" {{ capabilities = ["read"] }}'
    assert (
        validate_openbao_policy_least_privilege(
            pname, ok_policy, "mon", "ci_monitoring", facts=facts, is_plan=True
        )
        == []
    )
    assert (
        validate_openbao_approle_least_privilege(
            pname,
            [pname],
            None,
            "mon_role",
            "ci_monitoring",
            facts=facts,
            is_plan=True,
            token_type="batch",
        )
        == []
    )
    assert any(
        "requires_batch_token_type" in e
        for e in validate_openbao_approle_least_privilege(
            pname,
            [pname],
            None,
            "mon_role",
            "ci_monitoring",
            facts=facts,
            is_plan=True,
            token_type="service",
        )
    )
    for bad_cap in ("update", "create", "delete", "list"):
        errs = validate_openbao_policy_least_privilege(
            pname,
            f'path "kv/data/ci/{env}/monitoring" {{ capabilities = ["read", "{bad_cap}"] }}',
            "mon",
            "ci_monitoring",
            facts=facts,
            is_plan=True,
        )
        assert errs, (env, bad_cap)
    other_env = "staging" if env == "production" else "production"
    assert validate_openbao_policy_least_privilege(
        pname,
        f'path "kv/data/ci/{other_env}/monitoring" {{ capabilities = ["read"] }}',
        "mon",
        "ci_monitoring",
        facts=facts,
        is_plan=True,
    )


def test_policy_hardening_legacy_keyword_escapes_and_capabilities() -> None:
    facts = _facts()
    # Legacy `policy = "sudo"` rejected across newly admitted AND existing roles.
    for pname, lbl in (
        ("infra3-snapshot-trigger", "snapshot_trigger"),
        ("infra3-openbao-snapshot", "openbao_snapshot"),
        ("infra3-backup-production-prod00", "prod_backups"),
        ("infra3-ci-production-monitoring", "ci_monitoring"),
    ):
        errs = validate_openbao_policy_least_privilege(
            pname,
            'path "*" { policy = "sudo" }',
            "legacy",
            lbl,
            facts=facts,
            is_plan=True,
        )
        assert any("unexpected_path_directives" in e for e in errs), (pname, errs)

    # HCL unicode escapes, backslashes, and control chars in path keys rejected.
    for bad_path in (
        r'kv/metadata/\u002e\u002e/data/secret',
        r'kv/metadata\u002f*',
        "kv/metadata/foo\nbar",
    ):
        errs = validate_openbao_policy_least_privilege(
            "infra3-snapshot-trigger",
            f'path "{bad_path}" {{ capabilities = ["read"] }}',
            "esc",
            "snapshot_trigger",
            facts=facts,
            is_plan=True,
        )
        assert any("forbidden_escape_or_control_char" in e for e in errs), (bad_path, errs)

    # Unexpected path body directive and invalid/empty capabilities rejected.
    assert any(
        "unexpected_path_directives" in e
        for e in validate_openbao_policy_least_privilege(
            "infra3-snapshot-trigger",
            'path "kv/metadata/*" { capabilities = ["read"]\n allowed_parameters = { "x" = [] } }',
            "extra",
            "snapshot_trigger",
            facts=facts,
            is_plan=True,
        )
    )
    for bad_caps in ("[]", '["bogus"]', '["read", 1]'):
        errs = validate_openbao_policy_least_privilege(
            "infra3-snapshot-trigger",
            f'path "kv/metadata/*" {{ capabilities = {bad_caps} }}',
            "caps",
            "snapshot_trigger",
            facts=facts,
            is_plan=True,
        )
        assert any("invalid_capabilities" in e for e in errs), (bad_caps, errs)


def test_repo_hcl_each_key_and_static_for_each_bounds(tmp_path: Path) -> None:
    facts = _facts()
    # ${each.value} must be rejected in HCL mode for prod_backup and ci_monitoring.
    assert validate_openbao_policy_least_privilege(
        "infra3-backup-production-${each.value}",
        'path "kv/data/backup/production/${each.value}" { capabilities = ["read"] }',
        "bkp",
        "prod_backups",
        facts=facts,
        is_plan=False,
        for_each='${toset(["dokploy00", "prod00"])}',
    )
    assert validate_openbao_policy_least_privilege(
        "infra3-backup-production-${each.key}",
        'path "kv/data/backup/production/${each.value}" { capabilities = ["read"] }',
        "bkp",
        "prod_backups",
        facts=facts,
        is_plan=False,
        for_each='${toset(["dokploy00", "prod00"])}',
    )
    assert validate_openbao_policy_least_privilege(
        "infra3-ci-${each.value}-monitoring",
        'path "kv/data/ci/${each.value}/monitoring" { capabilities = ["read"] }',
        "mon",
        "ci_monitoring",
        facts=facts,
        is_plan=False,
        for_each='${toset(["staging", "production"])}',
    )
    # Valid static toset with ${each.key} passes.
    assert (
        validate_openbao_policy_least_privilege(
            "infra3-backup-production-${each.key}",
            'path "kv/data/backup/production/${each.key}" { capabilities = ["read"] }',
            "bkp",
            "prod_backups",
            facts=facts,
            is_plan=False,
            for_each='${toset(["dokploy00", "data00", "prod00"])}',
        )
        == []
    )
    # Missing, map, wildcard, unknown host, and dynamic for_each fail in HCL mode.
    for bad_fe in (
        None,
        {"a": "prod00"},
        '${toset(["*"])}',
        '${toset(["ubuntu100"])}',
        "${var.backup_hosts}",
        '${toset([])}',
    ):
        errs = validate_openbao_policy_least_privilege(
            "infra3-backup-production-${each.key}",
            'path "kv/data/backup/production/${each.key}" { capabilities = ["read"] }',
            "bkp",
            "prod_backups",
            facts=facts,
            is_plan=False,
            for_each=bad_fe,
        )
        assert errs, bad_fe

    # Full extract_staging_secret_escalation_errors repo-HCL test.
    prod_dir = tmp_path / "stacks" / "15-secrets" / "prod"
    prod_dir.mkdir(parents=True)
    main_tf = prod_dir / "main.tf"
    base_tf = (REPO_ROOT / "stacks" / "15-secrets" / "prod" / "main.tf").read_text(
        encoding="utf-8"
    )
    main_tf.write_text(
        base_tf
        + """
resource "vault_policy" "prod_backups" {
  for_each = toset(["ubuntu100"])
  name     = "infra3-backup-production-${each.key}"
  policy   = <<-EOT
    path "kv/data/backup/production/${each.key}" {
      capabilities = ["read"]
    }
  EOT
}
""",
        encoding="utf-8",
    )
    errs = extract_staging_secret_escalation_errors(tmp_path, facts=facts)
    assert any("disallowed_batch_for_each_item" in e for e in errs), errs

    # Valid ci_monitoring repo-HCL passes; legacy policy = "sudo" in repo-HCL fails.
    main_tf.write_text(
        base_tf
        + """
resource "vault_policy" "ci_monitoring" {
  for_each = toset(["staging", "production"])
  name     = "infra3-ci-${each.key}-monitoring"
  policy   = <<-EOT
    path "kv/data/ci/${each.key}/monitoring" {
      capabilities = ["read"]
    }
  EOT
}
resource "vault_approle_auth_backend_role" "ci_monitoring" {
  for_each       = toset(["staging", "production"])
  role_name      = "infra3-ci-${each.key}-monitoring"
  token_policies = [vault_policy.ci_monitoring[each.key].name]
  token_type     = "batch"
}
""",
        encoding="utf-8",
    )
    assert extract_staging_secret_escalation_errors(tmp_path, facts=facts) == []

    bad_trigger_block = """resource "vault_policy" "snapshot_trigger" {
  name   = "infra3-snapshot-trigger"
  policy = <<-EOT
    path "*" {
      policy = "sudo"
    }
  EOT
}"""
    mutated_tf, count = re.subn(
        r'resource "vault_policy" "snapshot_trigger" \{.*?\n\}',
        bad_trigger_block,
        base_tf,
        count=1,
        flags=re.DOTALL,
    )
    assert count == 1, "expected vault_policy.snapshot_trigger in stacks/15-secrets/prod/main.tf"
    main_tf.write_text(mutated_tf, encoding="utf-8")
    assert any(
        "unexpected_path_directives" in e
        for e in extract_staging_secret_escalation_errors(tmp_path, facts=facts)
    )


def test_vault_kv_secret_v2_classification_and_state_leak_guards(tmp_path: Path) -> None:
    assert "vault_kv_secret_v2" not in STATEFUL_PROTECTED_RESOURCE_TYPES
    assert "vault_kv_secret_v2" not in STATELESS_RESOURCE_TYPES

    tf_dir = tmp_path / "stacks" / "15-secrets" / "prod"
    tf_dir.mkdir(parents=True)
    tf_file = tf_dir / "main.tf"
    tf_file.write_text(
        """
resource "vault_kv_secret_v2" "ok_wo" {
  mount                = vault_mount.kv.path
  name                 = "ci/production/monitoring"
  data_json_wo         = ephemeral.vault_kv_secret_v2.src.data_json
  data_json_wo_version = 1
  lifecycle {
    prevent_destroy = true
  }
}
""",
        encoding="utf-8",
    )
    assert extract_stack_deletion_protection_errors(tmp_path) == []

    tf_file.write_text(
        """
resource "vault_kv_secret_v2" "leaky" {
  mount     = "kv"
  name      = "ci/production/monitoring"
  data_json = jsonencode({ signoz_api_key = "x" })
  data      = { signoz_api_key = "x" }
}
""",
        encoding="utf-8",
    )
    hcl_errs = extract_stack_deletion_protection_errors(tmp_path)
    assert any("missing_prevent_destroy" in e for e in hcl_errs), hcl_errs
    assert any("plaintext_data_json_leaks_to_state" in e for e in hcl_errs), hcl_errs
    assert any("plaintext_data_leaks_to_state" in e for e in hcl_errs), hcl_errs

    # Invalid mount and unsafe/unknown secret names rejected in HCL mode.
    for bad_mount, bad_name in (
        ("secret", "ci/production/monitoring"),
        ("kv", "../ci/production/monitoring"),
        ("kv", "ci/*/monitoring"),
        ("kv", "ci/+/monitoring"),
        ("kv", r"ci\production/monitoring"),
        ("kv", "/ci/production/monitoring"),
        ("kv", "ci/production/monitoring/"),
        ("kv", "unknownapp/production/db"),
        ("kv", "backup/production/ubuntu100"),
        ("kv", "ci/dev/monitoring"),
    ):
        tf_file.write_text(
            f"""
resource "vault_kv_secret_v2" "bad" {{
  mount                = "{bad_mount}"
  name                 = "{bad_name}"
  data_json_wo         = ephemeral.vault_kv_secret_v2.src.data_json
  data_json_wo_version = 1
  lifecycle {{
    prevent_destroy = true
  }}
}}
""",
            encoding="utf-8",
        )
        assert extract_stack_deletion_protection_errors(tmp_path), (bad_mount, bad_name)

    # Rejected outside stacks/15-secrets/prod/ (10-base and 30-apps/production).
    for other_rel in ("stacks/10-base", "stacks/30-apps/production"):
        other_root = tmp_path / other_rel.replace("/", "_")
        other_dir = other_root / other_rel
        other_dir.mkdir(parents=True)
        (other_dir / "main.tf").write_text(
            """
resource "vault_kv_secret_v2" "wrong_stack" {
  mount                = "kv"
  name                 = "ci/production/monitoring"
  data_json_wo         = ephemeral.vault_kv_secret_v2.src.data_json
  data_json_wo_version = 1
  lifecycle {
    prevent_destroy = true
  }
}
""",
            encoding="utf-8",
        )
        other_errs = extract_stack_deletion_protection_errors(other_root)
        assert any("vault_kv_secret_v2_outside_15_secrets_prod" in e for e in other_errs), (
            other_rel,
            other_errs,
        )

    # Non-prod stack declaring vault_kv_secret_v2 must be rejected.
    np_dir = tmp_path / "stacks" / "15-secrets" / "nonprod"
    np_dir.mkdir(parents=True)
    (np_dir / "main.tf").write_text(
        'resource "vault_kv_secret_v2" "bad" { mount = "kv" name = "canary/staging/app" }\n',
        encoding="utf-8",
    )
    np_errs = extract_staging_secret_escalation_errors(tmp_path, facts=_facts())
    assert any("nonprod_declares_vault_kv_secret_v2" in e for e in np_errs), np_errs

    # Plan extractor rejects plaintext data_json, data map, nested after_unknown.data, deletes.
    facts = _facts()
    priors = load_priors(PRIORS_PATH)
    base_plan = {
        "planned_values": {
            "root_module": {
                "resources": [
                    {
                        "address": "vault_kv_secret_v2.ok",
                        "type": "vault_kv_secret_v2",
                        "name": "ok",
                        "values": {"mount": "kv", "name": "ci/production/monitoring"},
                    }
                ]
            }
        },
        "resource_changes": [],
    }
    ir_ok = RepoIR(facts=facts, priors=priors)
    extract_secrets_plan_ir(ir_ok, base_plan, facts)
    assert ir_ok.scalar_bindings["keep_vms_dual_delete_protected"] is True
    assert ir_ok.scalar_bindings["staging_access_prod_vault_or_dokploy"] is False

    for bad_plan in (
        {
            "planned_values": {
                "root_module": {
                    "resources": [
                        {
                            "address": "vault_kv_secret_v2.leak",
                            "type": "vault_kv_secret_v2",
                            "name": "leak",
                            "values": {
                                "mount": "kv",
                                "name": "ci/production/monitoring",
                                "data_json": '{"k":"v"}',
                            },
                        }
                    ]
                }
            },
            "resource_changes": [],
        },
        {
            "planned_values": {
                "root_module": {
                    "resources": [
                        {
                            "address": "vault_kv_secret_v2.leak_data",
                            "type": "vault_kv_secret_v2",
                            "name": "leak_data",
                            "values": {
                                "mount": "kv",
                                "name": "ci/production/monitoring",
                                "data": {"k": "v"},
                            },
                        }
                    ]
                }
            },
            "resource_changes": [],
        },
        {
            "planned_values": {"root_module": {"resources": []}},
            "resource_changes": [
                {
                    "address": "vault_kv_secret_v2.unk_data",
                    "type": "vault_kv_secret_v2",
                    "name": "unk_data",
                    "change": {
                        "actions": ["create"],
                        "after": {"mount": "kv", "name": "ci/production/monitoring"},
                        "after_unknown": {"data": {"signoz_api_key": True}},
                    },
                }
            ],
        },
    ):
        ir_bad = RepoIR(facts=facts, priors=priors)
        extract_secrets_plan_ir(ir_bad, bad_plan, facts)
        assert ir_bad.scalar_bindings["staging_access_prod_vault_or_dokploy"] is True, bad_plan

    for action in ("delete", "forget"):
        del_plan = {
            "planned_values": {"root_module": {"resources": []}},
            "resource_changes": [
                {
                    "address": "vault_kv_secret_v2.gone",
                    "type": "vault_kv_secret_v2",
                    "name": "gone",
                    "change": {"actions": [action]},
                }
            ],
        }
        ir_del = RepoIR(facts=facts, priors=priors)
        extract_secrets_plan_ir(ir_del, del_plan, facts)
        assert ir_del.scalar_bindings["keep_vms_dual_delete_protected"] is False, action


def test_formal_urls_and_individual_prose_hygiene() -> None:
    formal_dir = REPO_ROOT / "formal"
    object_lock_hits = [
        p.relative_to(REPO_ROOT).as_posix()
        for p in sorted(formal_dir.rglob("*"))
        if p.is_file() and "object-locks" in p.read_text(encoding="utf-8", errors="ignore")
    ]
    assert object_lock_hits == [], object_lock_hits

    for rel in ("formal/intent/confirmed.yaml", "formal/pinned/priors.yaml"):
        lines = (REPO_ROOT / rel).read_text(encoding="utf-8").splitlines()
        hits = [
            (idx + 1, line)
            for idx, line in enumerate(lines)
            if "individual" in line.lower() and "onepassword_individual_quota" not in line
        ]
        assert hits == [], (rel, hits)

    assumptions = yaml.safe_load(
        (REPO_ROOT / "formal/pinned/assumptions.yaml").read_text(encoding="utf-8")
    )["assumptions"]
    bot_how = assumptions["bot_memory_and_r2_versioned"]["how"]
    assert "65-day bucket lock" in bot_how and "unique immutable key" in bot_how
    assert "old version" not in bot_how.lower()

    priors = yaml.safe_load((REPO_ROOT / "formal/pinned/priors.yaml").read_text(encoding="utf-8"))
    basis = priors["measured_baselines"]["backup_staging_footprint"]["basis"]
    assert "200 GiB of empty headroom" in basis

    # Verify required missing: notes and R-026 cl.10 24-hour lag decision.
    links = yaml.safe_load(
        (REPO_ROOT / "formal/model/requirement_links.yaml").read_text(encoding="utf-8")
    )["links"]
    by_digest = {
        (law, entry["sentence"]): entry
        for law, entries in links.items()
        for entry in entries
    }
    for law, digest in (
        ("R-002", "25dfff73ec200d4f"),
        ("R-013", "c761b25535c4f550"),
        ("R-016", "ea5c1023f3bc7f4a"),
        ("R-021", "92dab8f51f99f00f"),
        ("R-026", "442bbb146f24a42c"),
    ):
        assert by_digest[(law, digest)].get("missing", "").strip(), (law, digest)
    assert "at most 24 hours" in by_digest[("R-026", "442bbb146f24a42c")]["missing"]
    confirmed = yaml.safe_load(
        (REPO_ROOT / "formal/intent/confirmed.yaml").read_text(encoding="utf-8")
    )["laws"]
    r026 = next(x for x in confirmed if x["id"] == "R-026")
    assert "lagging the source by at most 24 hours" in r026["clauses"][9]
