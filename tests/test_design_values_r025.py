"""The size of the hand-written deployment code, and no copied application tests (R-025)."""

from __future__ import annotations

from formal.model.extractors.common import extract_glue_to_compose_ratio_facts
from tests.design_fakes import ROOT
from tests.test_design_values import design_value


def test_the_hand_written_scripts_stay_within_their_ratio() -> None:
    facts = extract_glue_to_compose_ratio_facts(ROOT)
    limit = design_value("glue_to_service_config_ratio_limit")

    assert facts["glue_lines"] <= limit * facts["compose_lines"], facts


def test_the_repository_holds_no_copy_of_an_application_test() -> None:
    copies = extract_glue_to_compose_ratio_facts(ROOT)["dup_files"]

    assert len(copies) == design_value("app_test_copies_in_repository"), copies
