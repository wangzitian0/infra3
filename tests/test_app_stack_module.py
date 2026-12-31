"""Unified app-stack module (#527): one definition serves staging, production, and preview."""

from __future__ import annotations

import json
from pathlib import Path

import hcl2

from lib.repo_reading.env_deploy import _CONTAINER_KEYS
from lib.repo_reading.env_hcl import Evaluator, Obj, top_blocks

ROOT = Path(__file__).resolve().parents[1]
APPS_TF = ROOT / "modules" / "stack" / "apps.tf"


def _eval_app_stacks(env: str, *, overrides: dict | None = None) -> Obj:
    tree = hcl2.parses(APPS_TF.read_text(encoding="utf-8"))
    locals_ = {
        n: e for kind, attrs in top_blocks(tree) if kind == "locals" for n, e in attrs.items()
    }
    docs = {
        "names.json": json.loads((ROOT / "names.json").read_text(encoding="utf-8")),
        "production.json": json.loads((ROOT / "production.json").read_text(encoding="utf-8")),
    }
    ov_obj = Obj(
        {
            k: (lambda v=v: Obj({fk: (lambda fv=fv: fv) for fk, fv in v.items()}))
            for k, v in (overrides or {}).items()
        }
    )
    variables = Obj(
        {
            "app_environment": lambda: env,
            "openbao_addr": lambda: "",
            "approle_credentials": Obj,
            "server_ids": lambda: Obj({"data00": lambda: "srv-d", "prod00": lambda: "srv-p"}),
            "app_overrides": lambda: ov_obj,
        }
    )
    ev = Evaluator("modules/stack", locals_, docs, variables=variables, root=ROOT)
    ev.special = lambda text: Obj() if text == _CONTAINER_KEYS else None
    val = ev.eval(locals_["app_compose_stacks"])
    assert isinstance(val, Obj)
    return val


def test_apps_tf_contains_no_hardcoded_canary_name() -> None:
    text = APPS_TF.read_text(encoding="utf-8")
    assert '"canary"' not in text
    assert "canary_" not in text


def test_staging_and_production_stacks_match_contract() -> None:
    staging = _eval_app_stacks("staging")
    assert set(staging) == {"canary_staging", "rustfs_staging"}
    canary_stg = staging["canary_staging"]()
    stg_sdk = canary_stg["sdk_env"]()
    assert stg_sdk["ENVIRONMENT"]() == "staging"
    assert stg_sdk["GIT_COMMIT_SHA"]() is None
    assert stg_sdk["RELEASE_ID"]() is None
    for moved in (
        "S3_ENDPOINT",
        "S3_BUCKET",
        "S3_REGION",
        "OTEL_EXPORTER_OTLP_ENDPOINT",
        "OTEL_SERVICE_NAME",
        "OPENPANEL_API_URL",
        "OPENPANEL_SCRIPT_URL",
        "FORWARDED_ALLOW_IPS",
        "GITHUB_ACTIONS",
    ):
        assert stg_sdk[moved]() is None, moved
    assert canary_stg["extra_env"]()["DATA_ROOT"]() == "/srv/infra3-staging/canary"
    assert staging["rustfs_staging"]()["extra_env"]()["DATA_PATH"]() == "/srv/rustfs-staging"

    production = _eval_app_stacks("production")
    assert set(production) == {"canary_production", "rustfs_production"}
    canary_prod = production["canary_production"]()
    prod_sdk = canary_prod["sdk_env"]()
    assert prod_sdk["ENVIRONMENT"]() == "production"
    assert isinstance(prod_sdk["GIT_COMMIT_SHA"](), str)
    assert isinstance(prod_sdk["RELEASE_ID"](), str)
    for moved in (
        "S3_ENDPOINT",
        "S3_BUCKET",
        "S3_REGION",
        "OTEL_EXPORTER_OTLP_ENDPOINT",
        "OTEL_SERVICE_NAME",
        "OPENPANEL_API_URL",
        "OPENPANEL_SCRIPT_URL",
        "FORWARDED_ALLOW_IPS",
        "GITHUB_ACTIONS",
    ):
        assert prod_sdk[moved]() is None, moved
    assert canary_prod["extra_env"]()["DATA_ROOT"]() == "/srv/infra3-prod/canary"
    assert production["rustfs_production"]()["extra_env"]()["DATA_PATH"]() == "/srv/rustfs/data"
    assert canary_prod["server_id"]() == "srv-p"
    assert production["rustfs_production"]()["server_id"]() == "srv-d"


def test_preview_environment_evaluates_cleanly() -> None:
    preview = _eval_app_stacks("preview")
    assert isinstance(preview, Obj)
