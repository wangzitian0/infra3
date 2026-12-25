"""Static contract and isolation tests for modules/stack, 10-base, and 15-secrets."""

from __future__ import annotations

import re
import shutil
import subprocess
from pathlib import Path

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


def test_dokploy_provider_encapsulated_only_in_modules_stack() -> None:
    dokploy_re = re.compile(
        r'\b(?:provider\s+"dokploy"|resource\s+"dokploy_|data\s+"dokploy_|dokploy\s*=)',
        re.IGNORECASE,
    )
    leaks: list[str] = []
    for tf in sorted((ROOT / "stacks").rglob("*.tf")):
        if dokploy_re.search(tf.read_text(encoding="utf-8")):
            leaks.append(tf.relative_to(ROOT).as_posix())
    assert leaks == [], f"Dokploy provider leaked outside modules/stack: {leaks}"
    mod_text = _all_tf_text("modules/stack")
    assert 'source  = "registry.terraform.io/dokploy/dokploy"' in mod_text
    assert 'provider "dokploy"' in mod_text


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
    assert 'path "kv/data/+/production/*"' in nonprod_text
    assert 'capabilities = ["deny"]' in nonprod_text


def test_no_hardcoded_ips_or_emails_in_new_iac_stacks() -> None:
    ip_re = re.compile(r"\b(?:10\.73\.\d+\.\d+|192\.168\.\d+\.\d+|100\.\d+\.\d+\.\d+)\b")
    email_re = re.compile(r"[A-Za-z0-9._%+-]+@(?:gmail|zitian|outlook|icloud)\.[A-Za-z]+")
    for sub in ("modules/stack", "stacks/10-base", "stacks/15-secrets"):
        for p in sorted((ROOT / sub).rglob("*.tf")):
            txt = p.read_text(encoding="utf-8")
            assert not ip_re.search(txt), f"Hardcoded IP in {p}"
            assert not email_re.search(txt), f"Hardcoded email in {p}"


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
