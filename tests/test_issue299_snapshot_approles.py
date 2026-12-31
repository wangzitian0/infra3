"""Regression tests for Issue #299 Slice 0: batch OpenBao snapshot and trigger AppRoles."""

from __future__ import annotations

from pathlib import Path

from lib.repo_reading.hcl import extract_hcl_resources, hcl_unquote

REPO_ROOT = Path(__file__).resolve().parents[1]

_SECRETS_MAIN_TF = REPO_ROOT / "stacks" / "15-secrets" / "prod" / "main.tf"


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
