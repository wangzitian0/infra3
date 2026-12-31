"""The size of the hand-written deployment code (R-025)."""

from __future__ import annotations

import yaml

from formal.model.extractors.common import extract_glue_to_compose_ratio_facts
from tests.design_fakes import ROOT
from tests.test_design_values import design_value


def test_the_hand_written_scripts_stay_within_their_ratio() -> None:
    facts = extract_glue_to_compose_ratio_facts(ROOT)
    limit = design_value("glue_to_service_config_ratio_limit")

    assert facts["glue_lines"] <= limit * facts["compose_lines"], facts


def _inline_lines(path: str) -> int:
    """Lines of the shell written in the steps of one workflow or composite action."""
    document = yaml.safe_load((ROOT / path).read_text(encoding="utf-8"))
    jobs = document.get("jobs") or {"action": document["runs"]}
    return sum(
        len(step["run"].splitlines())
        for job in jobs.values()
        for step in job.get("steps") or []
        if "run" in step
    )


def test_the_deployment_shell_with_its_inline_steps() -> None:
    files = [".github/workflows/iac.yml", ".github/workflows/iac-plan.yml"]
    files += [str(p.relative_to(ROOT)) for p in ROOT.glob(".github/actions/**/action.yml")]
    facts = extract_glue_to_compose_ratio_facts(ROOT)
    lines = facts["glue_lines"] + sum(_inline_lines(path) for path in files)
    limit = design_value("glue_to_service_config_ratio_limit")

    within = lines <= limit * facts["compose_lines"]
    assert within is design_value("deployment_shell_with_inline_steps_is_within_the_limit"), (
        lines,
        facts["compose_lines"],
    )
