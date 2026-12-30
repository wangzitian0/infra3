"""Regression tests for Issue #299 Slice 0: batch OpenBao snapshot and trigger AppRoles."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from formal.engine.paths import FACTS_PATH, PRIORS_PATH, REPO_ROOT, load_facts
from formal.engine.priors import load_priors
from formal.model.extractors.openbao_policy import (
    extract_staging_secret_escalation_errors,
    validate_openbao_approle_least_privilege,
    validate_openbao_policy_least_privilege,
)
from formal.model.extractors.plan_stacks import extract_secrets_plan_ir
from formal.model.ir_inventory import RepoIR
from formal.model.parsers import extract_hcl_resources, hcl_unquote

_SECRETS_MAIN_TF = REPO_ROOT / "stacks" / "15-secrets" / "prod" / "main.tf"

_EXPECTED_SNAPSHOT_POLICY = """\
path "sys/storage/raft/snapshot" {
  capabilities = ["read"]
}
path "kv/data/*" {
  capabilities = ["deny"]
}
"""

_EXPECTED_TRIGGER_POLICY = """\
path "kv/metadata/*" {
  capabilities = ["read", "list"]
}
path "sys/policies/acl" {
  capabilities = ["list"]
}
path "sys/policies/acl/*" {
  capabilities = ["read", "list"]
}
path "kv/data/*" {
  capabilities = ["deny"]
}
"""


def _facts() -> dict[str, Any]:
    return load_facts(FACTS_PATH)


def _write_mutated_stack(tmp_path: Path, text: str) -> Path:
    prod_dir = tmp_path / "stacks" / "15-secrets" / "prod"
    prod_dir.mkdir(parents=True, exist_ok=True)
    target = prod_dir / "main.tf"
    target.write_text(text, encoding="utf-8")
    return tmp_path


def test_live_15_secrets_declares_batch_snapshot_and_trigger_approles() -> None:
    rows, dups, perr = extract_hcl_resources(
        _SECRETS_MAIN_TF, frozenset({"vault_policy", "vault_approle_auth_backend_role"})
    )
    assert perr is None
    assert dups == []

    by_key = {(rt, str(hcl_unquote(lbl))): body for rt, lbl, body in rows}
    expected = (
        ("openbao_snapshot", "infra3-openbao-snapshot"),
        ("snapshot_trigger", "infra3-snapshot-trigger"),
    )
    for lbl, name in expected:
        pol = by_key.get(("vault_policy", lbl))
        assert pol is not None, f"missing vault_policy.{lbl}"
        assert hcl_unquote(pol["name"]) == name

        role = by_key.get(("vault_approle_auth_backend_role", lbl))
        assert role is not None, f"missing vault_approle_auth_backend_role.{lbl}"
        assert hcl_unquote(role["backend"]) == "${vault_auth_backend.approle.path}"
        assert hcl_unquote(role["role_name"]) == name
        assert [hcl_unquote(p) for p in role["token_policies"]] == [f"${{vault_policy.{lbl}.name}}"]
        assert hcl_unquote(role["token_type"]) == "batch"
        assert role["token_ttl"] == 900
        assert role["token_max_ttl"] == 3600


def test_live_repo_passes_staging_secret_escalation_extractor() -> None:
    assert extract_staging_secret_escalation_errors(REPO_ROOT, facts=_facts()) == []


def test_simulated_plan_validates_snapshot_and_trigger_roles_and_policies() -> None:
    facts = _facts()
    priors = load_priors(PRIORS_PATH)

    for lbl, name, policy_hcl in (
        ("openbao_snapshot", "infra3-openbao-snapshot", _EXPECTED_SNAPSHOT_POLICY),
        ("snapshot_trigger", "infra3-snapshot-trigger", _EXPECTED_TRIGGER_POLICY),
    ):
        assert (
            validate_openbao_policy_least_privilege(
                name, policy_hcl, f"vault_policy.{lbl}", lbl, facts=facts, is_plan=True
            )
            == []
        )
        assert (
            validate_openbao_approle_least_privilege(
                name,
                [name],
                None,
                f"vault_approle_auth_backend_role.{lbl}",
                lbl,
                facts=facts,
                is_plan=True,
                token_type="batch",
            )
            == []
        )

    plan_json = {
        "planned_values": {
            "root_module": {
                "resources": [
                    {
                        "address": "vault_policy.openbao_snapshot",
                        "type": "vault_policy",
                        "name": "openbao_snapshot",
                        "values": {
                            "name": "infra3-openbao-snapshot",
                            "policy": _EXPECTED_SNAPSHOT_POLICY,
                        },
                    },
                    {
                        "address": "vault_approle_auth_backend_role.openbao_snapshot",
                        "type": "vault_approle_auth_backend_role",
                        "name": "openbao_snapshot",
                        "values": {
                            "backend": "approle",
                            "role_name": "infra3-openbao-snapshot",
                            "token_policies": ["infra3-openbao-snapshot"],
                            "token_type": "batch",
                            "token_ttl": 900,
                            "token_max_ttl": 3600,
                        },
                    },
                    {
                        "address": "vault_policy.snapshot_trigger",
                        "type": "vault_policy",
                        "name": "snapshot_trigger",
                        "values": {
                            "name": "infra3-snapshot-trigger",
                            "policy": _EXPECTED_TRIGGER_POLICY,
                        },
                    },
                    {
                        "address": "vault_approle_auth_backend_role.snapshot_trigger",
                        "type": "vault_approle_auth_backend_role",
                        "name": "snapshot_trigger",
                        "values": {
                            "backend": "approle",
                            "role_name": "infra3-snapshot-trigger",
                            "token_policies": ["infra3-snapshot-trigger"],
                            "token_type": "batch",
                            "token_ttl": 900,
                            "token_max_ttl": 3600,
                        },
                    },
                ]
            }
        },
        "resource_changes": [],
    }
    ir = RepoIR(facts=facts, priors=priors)
    extract_secrets_plan_ir(ir, plan_json, facts)
    assert ir.scalar_bindings["keep_vms_dual_delete_protected"] is True
    assert ir.scalar_bindings["staging_access_prod_vault_or_dokploy"] is False


@pytest.mark.parametrize(
    ("role_name", "role_lbl"),
    (
        ("infra3-openbao-snapshot", "openbao_snapshot"),
        ("infra3-snapshot-trigger", "snapshot_trigger"),
    ),
)
@pytest.mark.parametrize("mutation", ("remove_token_type", "service_token_type"))
def test_mutation_bad_token_type_fails_closed(
    tmp_path: Path, role_name: str, role_lbl: str, mutation: str
) -> None:
    src = _SECRETS_MAIN_TF.read_text(encoding="utf-8")
    target = (
        f'  role_name      = "{role_name}"\n'
        f'  token_policies = [vault_policy.{role_lbl}.name]\n'
        '  token_type     = "batch"\n'
    )
    assert src.count(target) == 1
    if mutation == "remove_token_type":
        replacement = (
            f'  role_name      = "{role_name}"\n'
            f'  token_policies = [vault_policy.{role_lbl}.name]\n'
        )
    else:
        replacement = (
            f'  role_name      = "{role_name}"\n'
            f'  token_policies = [vault_policy.{role_lbl}.name]\n'
            '  token_type     = "service"\n'
        )
    root = _write_mutated_stack(tmp_path, src.replace(target, replacement, 1))
    errs = extract_staging_secret_escalation_errors(root, facts=_facts())
    assert any(
        f"approle.{role_lbl}:requires_batch_token_type" in e for e in errs
    ), (role_lbl, mutation, errs)


@pytest.mark.parametrize(
    ("policy_name", "policy_lbl", "err_token"),
    (
        ("infra3-openbao-snapshot", "openbao_snapshot", "snapshot_policy_covers_kv_data"),
        ("infra3-snapshot-trigger", "snapshot_trigger", "snapshot_trigger_covers_kv_data"),
    ),
)
def test_mutation_kv_data_read_fails_closed(
    tmp_path: Path, policy_name: str, policy_lbl: str, err_token: str
) -> None:
    src = _SECRETS_MAIN_TF.read_text(encoding="utf-8")
    marker = f'name   = "{policy_name}"\n'
    idx = src.find(marker)
    assert idx != -1
    deny_block = '    path "${vault_mount.kv.path}/data/*" {\n      capabilities = ["deny"]\n    }'
    read_block = '    path "${vault_mount.kv.path}/data/*" {\n      capabilities = ["read"]\n    }'
    block_idx = src.find(deny_block, idx)
    assert block_idx != -1
    mutated = src[:block_idx] + read_block + src[block_idx + len(deny_block) :]
    root = _write_mutated_stack(tmp_path, mutated)
    errs = extract_staging_secret_escalation_errors(root, facts=_facts())
    assert any(f":{policy_lbl}:{err_token}" in e for e in errs), (policy_lbl, errs)


def test_live_15_secrets_declares_dokploy00_prod_backups_batch_role() -> None:
    rows, dups, perr = extract_hcl_resources(
        _SECRETS_MAIN_TF, frozenset({"vault_policy", "vault_approle_auth_backend_role"})
    )
    assert perr is None
    assert dups == []
    by_key = {(rt, str(hcl_unquote(lbl))): body for rt, lbl, body in rows}
    pol = by_key.get(("vault_policy", "prod_backups"))
    role = by_key.get(("vault_approle_auth_backend_role", "prod_backups"))
    assert pol is not None
    assert role is not None
    assert 'toset(["dokploy00"])' in str(pol["for_each"])
    assert "infra3-backup-production-${each.key}" == hcl_unquote(pol["name"])
    assert "data/backup/production/${each.key}" in str(pol["policy"])
    assert hcl_unquote(role["token_type"]) == "batch"
    assert [hcl_unquote(p) for p in role["token_policies"]] == [
        "${vault_policy.prod_backups[each.key].name}"
    ]
