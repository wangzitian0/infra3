"""Tests for Issue #313: later pushes or non-apply dispatches cannot cancel production runs."""

from __future__ import annotations

import shutil
from pathlib import Path

import yaml

from formal.model.extractors.release_train import extract_release_train_facts

ROOT = Path(__file__).resolve().parents[1]


def _load_wf(name: str) -> dict:
    return yaml.safe_load((ROOT / ".github" / "workflows" / name).read_text(encoding="utf-8"))


def _eval_top_group(expr: str, *, event_name: str, ref: str, run_id: str) -> str:
    assert "github.event_name == 'pull_request'" in expr
    assert "github.ref" in expr
    assert "github.run_id" in expr
    return f"iac-{ref}" if event_name == "pull_request" else f"iac-{ref}-{run_id}"


def _eval_env_group(prefix: str, expr: str, *, event_name: str, action: str, run_id: str) -> str:
    assert "inputs.action != 'apply'" in expr
    assert "github.run_id" in expr
    if event_name == "workflow_dispatch" and action != "apply":
        return f"{prefix}-plan-{run_id}"
    return f"{prefix}-apply"


def test_iac_concurrency_isolates_queued_production_runs() -> None:
    iac = _load_wf("iac.yml")
    drift = _load_wf("drift.yml")
    top = iac["concurrency"]
    assert top["cancel-in-progress"] is False
    assert drift["concurrency"]["group"] != top["group"]

    # Three consecutive main runs receive distinct top-level concurrency groups.
    g_push_prod = _eval_top_group(
        top["group"], event_name="push", ref="refs/heads/main", run_id="101"
    )
    g_push_other = _eval_top_group(
        top["group"], event_name="push", ref="refs/heads/main", run_id="102"
    )
    g_dispatch_plan = _eval_top_group(
        top["group"], event_name="workflow_dispatch", ref="refs/heads/main", run_id="103"
    )
    assert len({g_push_prod, g_push_other, g_dispatch_plan}) == 3

    # Production apply shares a dedicated group, isolated from plan-summary and staging.
    prod_c = iac["jobs"]["production"]["concurrency"]
    stg_c = iac["jobs"]["staging"]["concurrency"]
    assert prod_c["cancel-in-progress"] is False
    assert stg_c["cancel-in-progress"] is False
    p_apply_1 = _eval_env_group(
        "iac-production", prod_c["group"], event_name="push", action="", run_id="101"
    )
    p_apply_2 = _eval_env_group(
        "iac-production",
        prod_c["group"],
        event_name="workflow_dispatch",
        action="apply",
        run_id="104",
    )
    p_plan = _eval_env_group(
        "iac-production",
        prod_c["group"],
        event_name="workflow_dispatch",
        action="plan-summary",
        run_id="103",
    )
    s_apply = _eval_env_group(
        "iac-staging", stg_c["group"], event_name="push", action="", run_id="102"
    )
    assert p_apply_1 == p_apply_2 == "iac-production-apply"
    assert p_plan != p_apply_1
    assert s_apply != p_apply_1


def test_release_train_extractor_rejects_shared_top_level_or_missing_prod_concurrency(
    tmp_path: Path,
) -> None:
    base = extract_release_train_facts(ROOT, ROOT / "production.json")
    assert base["max_active_runs"] == 1
    assert base["cancel_in_progress"] is False

    # Case 1: reverting top-level concurrency.group to iac-${{ github.ref }} fails.
    c1 = tmp_path / "case1"
    (c1 / ".github" / "workflows").mkdir(parents=True)
    iac_text = (ROOT / ".github" / "workflows" / "iac.yml").read_text(encoding="utf-8")
    shutil.copy2(ROOT / "production.json", c1 / "production.json")
    (c1 / ".github" / "workflows" / "iac.yml").write_text(
        iac_text.replace(
            "group: iac-${{ github.event_name == 'pull_request' && github.ref || "
            "format('{0}-{1}', github.ref, github.run_id) }}",
            "group: iac-${{ github.ref }}",
        ),
        encoding="utf-8",
    )
    r1 = extract_release_train_facts(c1, c1 / "production.json")
    assert r1["max_active_runs"] > 1
    assert any("github.run_id" in e for e in r1["errors"])

    # Case 2: removing job-level concurrency from jobs.production fails.
    c2 = tmp_path / "case2"
    (c2 / ".github" / "workflows").mkdir(parents=True)
    shutil.copy2(ROOT / "production.json", c2 / "production.json")
    prod_block = (
        "    concurrency:\n"
        "      group: iac-production-${{ github.event_name == 'workflow_dispatch' && "
        "inputs.action != 'apply' && format('plan-{0}', github.run_id) || 'apply' }}\n"
        "      cancel-in-progress: false\n"
    )
    assert prod_block in iac_text
    (c2 / ".github" / "workflows" / "iac.yml").write_text(
        iac_text.replace(prod_block, "", 1),
        encoding="utf-8",
    )
    r2 = extract_release_train_facts(c2, c2 / "production.json")
    assert r2["max_active_runs"] > 1
    assert any("production job must define concurrency.group" in e for e in r2["errors"])
