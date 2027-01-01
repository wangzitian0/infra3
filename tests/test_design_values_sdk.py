"""What infra2-sdk asks of the platform, read from this repository.

A value that the code does not follow yet carries `# today: ...` in formal/model/values.
"""

from __future__ import annotations

import re
import subprocess
from typing import Any

import pytest
import yaml

from formal.model.grounding import not_built
from tests.design_fakes import ROOT
from tests.test_design_values import design_value

DEMO = yaml.safe_load((ROOT / "services/canary/compose.yaml").read_text("utf-8"))["services"]
SDK_OWN = ("services/canary/env.manifest.json", "services/canary/sdk_shared_env.yaml")


def source(path: str) -> str:
    """A file of the repository without its comment lines."""
    return re.sub(r"(?m)^\s*(#|//).*$", "", (ROOT / path).read_text("utf-8"))


def given(*names: str) -> bool:
    """Something here hands the setting on, besides the two files that the SDK writes."""
    where = [":!docs", ":!tests", ":!formal", *(f":!{f}" for f in SDK_OWN)]
    return all(
        subprocess.run(["git", "grep", "-qw", name, "--", *where], cwd=ROOT).returncode == 0
        for name in names
    )


def step_of(check: str, path: str) -> int:
    """The step of a release that makes the check: before the stop (step 3), or after it."""
    return 2 if re.search(check, source(path)) else 4


APP_TF = source("modules/stack/apps.tf")
COMPOSE = source("lib/compose.py")
READ: list[tuple[Any, Any]] = [
    (given("DATABASE_URL"), design_value("settings_given_for_the_postgres")),
    (given("REDIS_URL"), design_value("settings_given_for_the_redis")),
    (
        given("S3_ENDPOINT", "S3_BUCKET", "S3_ACCESS_KEY", "S3_SECRET_KEY"),
        design_value("settings_given_for_the_object_store"),
    ),
    (given("S3_PUBLIC_ENDPOINT"), design_value("settings_given_for_the_public_file_link")),
    (
        given("NEXT_PUBLIC_OTEL_EXPORTER_OTLP_ENDPOINT"),
        design_value("settings_given_for_the_browser_trace"),
    ),
    (
        given("OTEL_EXPORTER_OTLP_ENDPOINT", "OTEL_SERVICE_NAME"),
        design_value("settings_given_for_the_telemetry_store"),
    ),
    (given("PREFECT_API_URL", "JOBS_QUEUE"), design_value("settings_given_for_the_job_server")),
    (
        given("LLM_PROVIDER", "LLM_BASE_URL", "LLM_API_KEY", "LLM_SMALL_MODEL"),
        design_value("settings_given_for_the_model_vendor"),
    ),
    (
        given("OPENPANEL_API_URL", "OPENPANEL_CLIENT_ID"),
        design_value("settings_given_for_the_product_analytics"),
    ),
    (given("NOTIFY_URLS"), design_value("settings_given_for_the_mail_vendor")),
    (
        given("GOOGLE_OAUTH_CLIENT_ID", "GOOGLE_OAUTH_CLIENT_SECRET"),
        design_value("settings_given_for_the_social_sign_in"),
    ),
    (
        int(str(DEMO["app"].get("stop_grace_period", "10s")).rstrip("s")),
        design_value("app_stop_grace_sec"),
    ),
    (
        "PREFECT_SERVER_CONCURRENCY_LEASE_STORAGE" in DEMO["prefect"].get("environment", {}),
        design_value("job_slots_survive_a_restart"),
    ),
    (
        '"FORWARDED_ALLOW_IPS"] = "127.0.0.1,::1"' not in COMPOSE,
        design_value("the_application_trusts_the_gateway_only"),
    ),
    ("ratelimit" in COMPOSE.lower(), design_value("the_gateway_limits_sign_in_by_address")),
    (
        step_of("check-schema", "lib/probes/app_acceptance.py"),
        design_value("release_step_that_checks_the_schema"),
    ),
    (
        "OBJECT_STORE" in source("stacks/15-secrets/provision.py") and 2 or 0,
        design_value("storage_keys_made_by_hand_for_a_new_app"),
    ),
    (
        not re.search(r"GIT_COMMIT_SHA\s*=\s*local\.is_prod_env", APP_TF),
        design_value("the_commit_reported_is_the_one_in_the_image"),
    ),
    (
        not re.search(r"CONFIGURATION_SHA256\s*=\s*null", APP_TF),
        design_value("the_settings_hash_is_made_from_what_is_deployed"),
    ),
    (
        "prefect" in source("services/otlp/alert_runner.py").lower(),
        design_value("failed_and_late_jobs_raise_an_alert"),
    ),
    (
        int("degraded" not in source("services/watchdog/worker.js")),
        design_value("health_checks_that_read_the_status_code_only"),
    ),
]


@pytest.mark.parametrize(("measured", "stated"), READ)
def test_the_code_has_what_is_stated_for_it(measured: Any, stated: Any) -> None:
    assert measured == stated


@pytest.mark.parametrize(("name", "today", "design"), not_built(ROOT))
@pytest.mark.xfail(strict=True, reason="the design asks for it and the code does not do it yet")
def test_the_code_follows_the_design(name: str, today: Any, design: Any) -> None:
    assert today == design, name
