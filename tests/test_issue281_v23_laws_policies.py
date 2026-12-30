"""Unit and contract tests for Issue #281 Slices 1 & 2 (v2.3 laws, priors, OpenBao batch roles)."""

from __future__ import annotations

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


def test_vault_kv_secret_v2_classification_and_state_leak_guards(tmp_path: Path) -> None:
    assert "vault_kv_secret_v2" in STATEFUL_PROTECTED_RESOURCE_TYPES
    assert "vault_kv_secret_v2" not in STATELESS_RESOURCE_TYPES

    tf_dir = tmp_path / "stacks" / "15-secrets" / "prod"
    tf_dir.mkdir(parents=True)
    tf_file = tf_dir / "main.tf"
    tf_file.write_text(
        """
resource "vault_kv_secret_v2" "ok_wo" {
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
    assert extract_stack_deletion_protection_errors(tmp_path) == []

    tf_file.write_text(
        """
resource "vault_kv_secret_v2" "leaky" {
  mount     = "kv"
  name      = "ci/production/monitoring"
  data_json = jsonencode({ signoz_api_key = "x" })
}
""",
        encoding="utf-8",
    )
    hcl_errs = extract_stack_deletion_protection_errors(tmp_path)
    assert any("missing_prevent_destroy" in e for e in hcl_errs), hcl_errs
    assert any("plaintext_data_json_leaks_to_state" in e for e in hcl_errs), hcl_errs

    # Non-prod stack declaring vault_kv_secret_v2 must be rejected.
    np_dir = tmp_path / "stacks" / "15-secrets" / "nonprod"
    np_dir.mkdir(parents=True)
    (np_dir / "main.tf").write_text(
        'resource "vault_kv_secret_v2" "bad" { mount = "kv" name = "canary/staging/app" }\n',
        encoding="utf-8",
    )
    np_errs = extract_staging_secret_escalation_errors(tmp_path, facts=_facts())
    assert any("nonprod_declares_vault_kv_secret_v2" in e for e in np_errs), np_errs

    # Plan extractor rejects plaintext data_json and destructive deletes, accepts write-only.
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

    leak_plan = {
        "planned_values": {
            "root_module": {
                "resources": [
                    {
                        "address": "vault_kv_secret_v2.leak",
                        "type": "vault_kv_secret_v2",
                        "name": "leak",
                        "values": {"mount": "kv", "data_json": '{"k":"v"}'},
                    }
                ]
            }
        },
        "resource_changes": [],
    }
    ir_leak = RepoIR(facts=facts, priors=priors)
    extract_secrets_plan_ir(ir_leak, leak_plan, facts)
    assert ir_leak.scalar_bindings["staging_access_prod_vault_or_dokploy"] is True

    del_plan = {
        "planned_values": {"root_module": {"resources": []}},
        "resource_changes": [
            {
                "address": "vault_kv_secret_v2.gone",
                "type": "vault_kv_secret_v2",
                "name": "gone",
                "change": {"actions": ["delete"]},
            }
        ],
    }
    ir_del = RepoIR(facts=facts, priors=priors)
    extract_secrets_plan_ir(ir_del, del_plan, facts)
    assert ir_del.scalar_bindings["keep_vms_dual_delete_protected"] is False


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
