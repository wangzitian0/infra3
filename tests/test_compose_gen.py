"""Tests for deterministic app compose generation from services/<app>/app.yaml (#453)."""

from __future__ import annotations

import shutil
import subprocess
import sys
from pathlib import Path

import yaml

from lib.compose import render_app_compose, resolve_app_settings

ROOT = Path(__file__).resolve().parents[1]

_DUMMY_ENV = {
    "VAULT_AGENT_CONTAINER": "vault-test",
    "VAULT_ADDR": "http://bao.invalid:8200",
    "SECRET_PATH": "canary/staging/app",
    "POSTGRES_CONTAINER": "pg-test",
    "REDIS_CONTAINER": "rd-test",
    "APP_CONTAINER": "app-test",
    "DATA_ROOT": "/srv/test",
    "ENVIRONMENT": "staging",
    "SERVICE_VERSION": "v4.19.14",
    "INFRA_SERVICE_ID": "canary/app",
    "PUBLIC_DOMAIN": "app.example.invalid",
}


def test_canary_app_yaml_is_concise_and_compose_matches_generator() -> None:
    lines = (ROOT / "services/canary/app.yaml").read_text(encoding="utf-8").splitlines()
    assert len(lines) <= 30
    proc = subprocess.run(
        [sys.executable, "-m", "lib.compose", "--check"],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr


def test_hand_edited_generated_compose_fails_check(tmp_path: Path) -> None:
    shutil.copy2(ROOT / "facts.yaml", tmp_path / "facts.yaml")
    dst = tmp_path / "services/canary"
    dst.mkdir(parents=True)
    shutil.copy2(ROOT / "services/canary/app.yaml", dst / "app.yaml")
    shutil.copy2(ROOT / "services/canary/compose.yaml", dst / "compose.yaml")

    ok = subprocess.run(
        [sys.executable, "-m", "lib.compose", "--check", "--root", str(tmp_path)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert ok.returncode == 0, ok.stdout + ok.stderr

    compose_path = dst / "compose.yaml"
    compose_path.write_text(compose_path.read_text(encoding="utf-8") + "# hand edit\n", "utf-8")
    drifted = subprocess.run(
        [sys.executable, "-m", "lib.compose", "--check", "--root", str(tmp_path)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert drifted.returncode != 0
    assert "services/canary/compose.yaml" in drifted.stderr


def test_minimal_postgres_only_app_omits_unused_services() -> None:
    rendered = render_app_compose(
        "widget",
        {"image": "ghcr.io/example/widget:v1.0.0@sha256:" + "a" * 64, "port": 8080},
        {"stores": ["postgres"]},
    )
    doc = yaml.safe_load(rendered)
    assert set(doc["services"]) == {"vault-agent", "postgres", "app"}
    assert "redis" not in doc["services"]
    assert "prefect" not in doc["services"]
    assert "s3-init" not in doc["services"]
    assert "PREFECT_API_URL" not in doc["services"]["app"]["environment"]
    assert "S3_ENDPOINT" not in doc["services"]["app"]["environment"]
    assert doc["services"]["app"]["depends_on"] == {"postgres": {"condition": "service_healthy"}}


def test_canary_compose_keeps_only_bootstrap_and_identity_keys() -> None:
    doc = yaml.safe_load((ROOT / "services/canary/compose.yaml").read_text(encoding="utf-8"))
    svcs = doc["services"]
    assert set(svcs["vault-agent"]["environment"]) == {
        "VAULT_ADDR",
        "VAULT_ROLE_ID",
        "VAULT_SECRET_ID",
        "SECRET_PATH",
    }
    assert set(svcs["app"]["environment"]) == {
        "PORT",
        "ENVIRONMENT",
        "SERVICE_VERSION",
        "GIT_COMMIT_SHA",
        "IMAGE_DIGEST",
        "CONFIGURATION_SHA256",
        "RELEASE_ID",
        "INFRA_SERVICE_ID",
    }
    for proc in ("worker", "reminders"):
        assert set(svcs[proc]["environment"]) == {
            "ENVIRONMENT",
            "SERVICE_VERSION",
            "INFRA_SERVICE_ID",
        }
    assert "environment" not in svcs["s3-init"]
    if shutil.which("docker") is not None:
        proc = subprocess.run(
            ["docker", "compose", "-f", "-", "config"],
            input=(ROOT / "services/canary/compose.yaml").read_text(encoding="utf-8"),
            env={**_DUMMY_ENV, "PATH": "/usr/local/bin:/usr/bin:/bin"},
            capture_output=True,
            text=True,
            check=True,
        )
        cfg = yaml.safe_load(proc.stdout)
        assert "${OTEL_SERVICE_NAME:-infra3-canary}-worker" in " ".join(
            cfg["services"]["worker"]["command"]
        )
        assert "PREFECT_RUNNER_POLL_FREQUENCY=2" in " ".join(
            cfg["services"]["reminders"]["command"]
        )


def test_resolve_app_settings_across_environments() -> None:
    import json

    facts = yaml.safe_load((ROOT / "facts.yaml").read_text(encoding="utf-8"))
    names_doc = json.loads((ROOT / "names.json").read_text(encoding="utf-8"))
    app_spec = yaml.safe_load((ROOT / "services/canary/app.yaml").read_text(encoding="utf-8"))

    stg = resolve_app_settings("canary", "staging", facts, names_doc, app_spec)
    assert stg["APP_PUBLIC_URL"] == "https://infra3-staging.xiaozai.win"
    assert stg["S3_ENDPOINT"] == "http://s3-staging.in.zitian.party:9000"
    assert stg["OTEL_SERVICE_NAME"] == "infra3-canary-staging"
    assert stg["CANARY_DOMAIN"] == "infra3-staging.xiaozai.win"
    assert stg["REDIS_KEY_PREFIX"] == "canary:staging:"
    assert stg["S3_KEY_PREFIX"] == "canary/staging/"
    assert stg["PREFECT_API_URL"] == "http://prefect:4200/api"

    prod = resolve_app_settings("canary", "production", facts, names_doc, app_spec)
    assert prod["APP_PUBLIC_URL"] == "https://infra3.xiaozai.win"
    assert prod["S3_ENDPOINT"] == "http://s3.in.zitian.party:9000"
    assert prod["OTEL_SERVICE_NAME"] == "infra3-canary-production"
    assert prod["CANARY_DOMAIN"] == "infra3.xiaozai.win"

    prev = resolve_app_settings(
        "canary",
        "preview",
        facts,
        names_doc,
        app_spec,
        domain="preview-123-canary.invalid",
        s3_endpoint="http://preview-rustfs:9000",
        s3_bucket="canary-todo",
        otlp_endpoint="http://127.0.0.1:14318",
    )
    assert prev["APP_PUBLIC_URL"] == "https://preview-123-canary.invalid"
    assert prev["S3_ENDPOINT"] == "http://preview-rustfs:9000"
    assert prev["OTEL_EXPORTER_OTLP_ENDPOINT"] == "http://127.0.0.1:14318"
    assert prev["CANARY_DOMAIN"] == "preview-123-canary.invalid"
    assert prev["CANARY_SERVICE_NAME"] == "canary-preview"
    for identity_key in (
        "PORT",
        "ENVIRONMENT",
        "SERVICE_VERSION",
        "GIT_COMMIT_SHA",
        "IMAGE_DIGEST",
        "CONFIGURATION_SHA256",
        "RELEASE_ID",
        "INFRA_SERVICE_ID",
    ):
        assert identity_key not in stg and identity_key not in prod and identity_key not in prev
