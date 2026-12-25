"""Static contract and isolation tests for modules/stack, 10-base, and 15-secrets."""

from __future__ import annotations

import re
import shutil
import subprocess
from pathlib import Path

import hcl2
import pytest

ROOT = Path(__file__).resolve().parents[1]

_SDK_REQUIRED_ENV_KEYS = (
    "DATABASE_URL",
    "REDIS_URL",
    "S3_ENDPOINT",
    "S3_BUCKET",
    "S3_ACCESS_KEY_ID",
    "S3_SECRET_ACCESS_KEY",
    "S3_REGION",
    "OTEL_EXPORTER_OTLP_ENDPOINT",
    "OTEL_SERVICE_NAME",
    "OPENPANEL_API_URL",
    "OPENPANEL_CLIENT_ID",
    "LLM_API_KEY",
    "LLM_BASE_URL",
    "PORT",
    "ENVIRONMENT",
    "SERVICE_VERSION",
    "GIT_COMMIT_SHA",
    "IMAGE_DIGEST",
    "CONFIGURATION_SHA256",
    "RELEASE_ID",
    "INFRA_SERVICE_ID",
)


def _all_tf_text(rel_dir: str) -> str:
    base = ROOT / rel_dir
    return "\n".join(p.read_text(encoding="utf-8") for p in sorted(base.rglob("*.tf")))


def test_modules_stack_declares_full_sdk_env_and_dollar_escaping() -> None:
    mod_text = _all_tf_text("modules/stack")
    missing = [key for key in _SDK_REQUIRED_ENV_KEYS if key not in mod_text]
    assert missing == [], f"modules/stack missing SDK env keys: {missing}"
    assert 'replace(cfg_body, "$", "$$")' in mod_text
    assert 'certificate_type = "none"' in mod_text


def test_10_base_access_and_hygiene_invariants() -> None:
    base_text = _all_tf_text("stacks/10-base")
    assert 'bucket                      = "infra3-state-prod"' in base_text
    assert 'key                         = "stacks/10-base/terraform.tfstate"' in base_text
    assert 'key                         = "stacks/10-base/nodes/terraform.tfstate"' in base_text
    assert "allow_ci_staging    = false" in base_text
    assert "allow_ci_production = true" in base_text
    assert "dokploy-tcp." in base_text
    assert "dokploy-staging-tcp." in base_text
    assert "tcp://" in base_text
    assert 'decision   = "non_identity"' in base_text
    assert 'decision   = "bypass"' not in base_text
    for forbidden in ("xiaozai00", "cat00", "cat01", "cat02", "ops00"):
        assert forbidden not in base_text
    assert "default     = []" in base_text


def test_15_secrets_state_split_and_cross_env_deny_policies() -> None:
    prod_text = _all_tf_text("stacks/15-secrets/prod")
    nonprod_text = _all_tf_text("stacks/15-secrets/nonprod")
    assert 'bucket                      = "infra3-state-prod"' in prod_text
    assert 'key                         = "stacks/15-secrets/prod/terraform.tfstate"' in prod_text
    assert 'bucket                      = "infra3-state-nonprod"' in nonprod_text
    assert (
        'key                         = "stacks/15-secrets/nonprod/terraform.tfstate"'
        in nonprod_text
    )
    assert 'path "${vault_mount.kv.path}/data/+/staging/*"' in prod_text
    assert 'path "${vault_mount.kv.path}/data/+/production/*"' in prod_text
    assert 'capabilities = ["deny"]' in prod_text


def _extract_resource_map(tf_ast: dict) -> dict[tuple[str, str], dict]:
    out: dict[tuple[str, str], dict] = {}
    for block in tf_ast.get("resource") or ():
        for rtype, entries in block.items():
            if rtype.startswith("__"):
                continue
            for name, body in entries.items():
                if not name.startswith("__"):
                    out[(_unquote_hcl_str(rtype), _unquote_hcl_str(name))] = body
    return out


def _unquote_hcl_str(raw: str) -> str:
    s = raw.strip()
    if len(s) >= 2 and s[0] == '"' and s[-1] == '"':
        return s[1:-1]
    return s


def _strip_heredoc(raw: str) -> str:
    s = _unquote_hcl_str(raw)
    m = re.match(r"^<<-?([A-Za-z_][A-Za-z0-9_]*)\n(.*)\n\s*\1$", s, re.DOTALL)
    if m:
        return m.group(2)
    return s


def _extract_ci_nonprod_policy_rules(prod_res: dict[tuple[str, str], dict]) -> dict[str, set[str]]:
    raw_policy = prod_res[("vault_policy", "ci_nonprod")]["policy"]
    policy_hcl = (
        _strip_heredoc(raw_policy)
        .replace("${vault_mount.kv.path}", "kv")
        .replace("${vault_auth_backend.approle.path}", "approle")
    )
    policy_ast = hcl2.loads(policy_hcl)
    rules: dict[str, set[str]] = {}
    for block in policy_ast.get("path") or ():
        for raw_path, body in block.items():
            if raw_path.startswith("__"):
                continue
            caps = {_unquote_hcl_str(c) for c in (body.get("capabilities") or ())}
            rules[_unquote_hcl_str(raw_path)] = caps
    return rules


def test_15_secrets_ci_nonprod_cannot_write_policies_or_roles() -> None:
    prod_ast = hcl2.loads((ROOT / "stacks/15-secrets/prod/main.tf").read_text(encoding="utf-8"))
    nonprod_ast = hcl2.loads(
        (ROOT / "stacks/15-secrets/nonprod/main.tf").read_text(encoding="utf-8")
    )

    prod_res = _extract_resource_map(prod_ast)
    for required in (
        ("vault_policy", "prod_apps"),
        ("vault_policy", "staging_apps"),
        ("vault_policy", "ci_nonprod"),
        ("vault_approle_auth_backend_role", "prod_apps"),
        ("vault_approle_auth_backend_role", "staging_apps"),
        ("vault_approle_auth_backend_role", "ci_nonprod"),
    ):
        assert required in prod_res, f"missing {required} in stacks/15-secrets/prod/main.tf"

    nonprod_res = _extract_resource_map(nonprod_ast)
    assert not nonprod_res, f"stacks/15-secrets/nonprod must declare zero resources: {nonprod_res}"
    removed = {}
    for block in nonprod_ast.get("removed") or ():
        raw_from = block.get("from", "")
        addr = raw_from[2:-1] if raw_from.startswith("${") and raw_from.endswith("}") else raw_from
        lc = (block.get("lifecycle") or [{}])[0]
        removed[addr] = lc.get("destroy")
    assert removed.get("vault_policy.staging_apps") is False
    assert removed.get("vault_approle_auth_backend_role.staging_apps") is False

    rules = _extract_ci_nonprod_policy_rules(prod_res)

    for required_deny in (
        "sys/policies/*",
        "auth/approle/role/*",
        "kv/data/+/production/*",
        "kv/metadata/+/production/*",
    ):
        assert rules.get(required_deny) == {"deny"}, f"expected deny on {required_deny}"

    mutating = {"create", "update", "delete", "sudo"}
    for path_key, caps in rules.items():
        if path_key.startswith("sys/policies") or (
            path_key.startswith("auth/") and "/role" in path_key
        ):
            assert not (caps & mutating), (
                f"ci_nonprod must not hold {sorted(caps & mutating)} on {path_key}"
            )
        if caps & {"create", "update", "delete"}:
            assert path_key.startswith(("kv/data/+/staging/", "kv/metadata/+/staging/")), (
                f"unexpected write grant for ci_nonprod on {path_key}: {sorted(caps)}"
            )


def test_iac_stacks_tofu_fmt_check() -> None:
    if shutil.which("tofu") is None:
        pytest.skip("tofu CLI not installed in python-only ci.yml job (enforced in iac.yml)")
    res = subprocess.run(
        ["bash", str(ROOT / "scripts" / "run_iac_stack.sh"), "fmt-check"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert res.returncode == 0, f"tofu fmt -check failed:\n{res.stdout}\n{res.stderr}"


def test_dokploy_server_omits_description_due_to_null_return() -> None:
    main_tf = (ROOT / "modules" / "stack" / "main.tf").read_text(encoding="utf-8")
    m = re.search(r'resource\s+"dokploy_server"\s+"remote"\s*\{(.*?)\n\}', main_tf, re.DOTALL)
    assert m is not None
    assert "description" not in m.group(1), "dokploy_server must omit description (returns null)"
