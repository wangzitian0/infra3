"""Tests for deterministic app compose generation from services/<app>/app.yaml (#453)."""

from __future__ import annotations

import json
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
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
    "S3_ENDPOINT": "http://s3.invalid:9000",
    "S3_BUCKET": "test",
    "ENVIRONMENT": "staging",
    "SERVICE_VERSION": "v4.19.14",
    "INFRA_SERVICE_ID": "canary/app",
    "OTEL_EXPORTER_OTLP_ENDPOINT": "http://otlp.invalid:4318",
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
    assert set(doc["services"]) == {"vault-agent", "postgres", "app", "release-check"}
    assert "redis" not in doc["services"]
    assert "prefect" not in doc["services"]
    assert "s3-init" not in doc["services"]
    assert "PREFECT_API_URL" not in doc["services"]["app"]["environment"]
    assert "S3_ENDPOINT" not in doc["services"]["app"]["environment"]
    assert doc["services"]["app"]["depends_on"] == {"postgres": {"condition": "service_healthy"}}


def test_canary_compose_config_matches_baseline() -> None:
    if shutil.which("docker") is None:
        return
    base_txt = subprocess.check_output(
        ["git", "-C", str(ROOT), "show", "HEAD:services/canary/compose.yaml"],
        text=True,
    )
    gen_txt = (ROOT / "services/canary/compose.yaml").read_text(encoding="utf-8")

    def cfg(content: str) -> dict:
        proc = subprocess.run(
            ["docker", "compose", "-f", "-", "config"],
            input=content,
            env={**_DUMMY_ENV, "PATH": "/usr/local/bin:/usr/bin:/bin"},
            capture_output=True,
            text=True,
            check=True,
        )
        return yaml.safe_load(proc.stdout)

    assert cfg(gen_txt) == cfg(base_txt)


def test_resolve_app_settings_across_environments() -> None:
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


def _seen_by_programs(
    at: Path, compose: str, platform: dict[str, str], stored: dict[str, str]
) -> dict[tuple[str, str], tuple[set[str], dict[str, str]]]:
    """Run each command and healthcheck that reads the secret file, with `env` in place of Python,
    and tell which settings the service was given and what the program then sees."""

    def filled(match: re.Match[str]) -> str:
        return platform.get(match[1]) or (match[3] if match[2] == "-" else "") or ""

    secrets, python = at / "app.env", at / "python"
    secrets.write_text("".join(f"export {k}='{v}'\n" for k, v in stored.items()), "utf-8")
    python.write_text("#!/bin/sh\necho ---\nexec env\n", encoding="utf-8")
    python.chmod(0o755)
    seen = {}
    for name, service in yaml.safe_load(compose)["services"].items():
        own = {
            key: re.sub(r"\$\{(\w+)(?::([-?])([^}]*))?\}", filled, str(value))
            for key, value in (service.get("environment") or {}).items()
        }
        scripts = {
            "command": (service.get("command") or [""])[-1],
            "healthcheck": (service.get("healthcheck") or {"test": [""]})["test"][-1],
        }
        for kind, script in scripts.items():
            if ". /secrets/app.env" not in script or "python" not in script:
                continue
            done = subprocess.run(
                ["sh", "-c", script.replace("$$", "$").replace("/secrets/app.env", str(secrets))],
                env={**own, "PATH": f"{at}:/usr/bin:/bin"},
                capture_output=True,
                text=True,
                timeout=30,
                check=True,
            )
            last = done.stdout.split("---\n")[-1].splitlines()
            seen[name, kind] = (set(own), dict(line.split("=", 1) for line in last if "=" in line))
    return seen


@pytest.mark.parametrize("env", ["staging", "production"])
@pytest.mark.parametrize("app", sorted(p.parent.name for p in ROOT.glob("services/*/app.yaml")))
def test_the_stored_settings_replace_no_setting_of_a_process(
    app: str, env: str, tmp_path: Path
) -> None:
    """One secret file serves every process of an app and is read after the process's own settings:
    what a program sees must not depend on whether the file repeats a setting (#588)."""
    facts = yaml.safe_load((ROOT / "facts.yaml").read_text("utf-8"))
    names_doc = json.loads((ROOT / "names.json").read_text("utf-8"))
    spec = yaml.safe_load((ROOT / f"services/{app}/app.yaml").read_text("utf-8"))
    compose = (ROOT / f"services/{app}/compose.yaml").read_text("utf-8")
    stored = resolve_app_settings(app, env, facts, names_doc, spec)
    domain = names_doc["instances"][f"{app}:{env}"]["domain"]
    platform = {**_DUMMY_ENV, **stored, "ENVIRONMENT": env, "PUBLIC_DOMAIN": domain}

    without = _seen_by_programs(tmp_path, compose, platform, {})
    with_file = _seen_by_programs(tmp_path, compose, platform, stored)

    replaced = {
        (*program, key): (seen[key], with_file[program][1][key])
        for program, (own, seen) in without.items()
        for key in own
        if seen[key] != with_file[program][1][key]
    }
    assert not replaced
    suffixes = {"app": ""} | {
        name: process.get("otel_suffix", f"-{name}") for name, process in spec["processes"].items()
    }
    for seen in (without, with_file):
        names = {p: got["OTEL_SERVICE_NAME"] for p, (_, got) in seen.items() if p[0] in suffixes}
        assert names == {p: f"infra3-{app}-{env}{suffixes[p[0]]}" for p in names}
        assert {(name, "command") for name in suffixes} <= set(names)
