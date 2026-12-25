from __future__ import annotations

import copy

import pytest

from lib.names import build_names_table, decode, encode
from lib.ssot import FACTS_PATH, NAMES_PATH, load_facts


def test_counts_and_round_trip() -> None:
    facts = load_facts(FACTS_PATH)
    table = build_names_table(facts)
    assert len(facts["apps"]) == 7
    assert len(table["instances"]) == 12
    assert len(table["reverse"]) > 0
    for name, coord in table["reverse"].items():
        assert decode(name, table) == coord


def test_infra2_live_name_parity() -> None:
    facts = load_facts(FACTS_PATH)

    fr_prod = encode("finance_report", "production", facts)
    assert fr_prod["domain"] == "report.zitian.party"
    assert fr_prod["container"] == "finance_report-app"
    assert fr_prod["store_containers"] == {
        "postgres": "finance_report-postgres",
        "redis": "finance_report-redis",
    }
    assert fr_prod["secret_paths"]["app"] == "finance_report/production/app"

    fr_staging = encode("finance_report", "staging", facts)
    assert fr_staging["domain"] == "report-staging.zitian.party"
    assert fr_staging["container"] == "finance_report-app-staging"
    assert fr_staging["store_containers"] == {
        "postgres": "finance_report-postgres-staging",
        "redis": "finance_report-redis-staging",
    }
    assert fr_staging["secret_paths"]["app"] == "finance_report/staging/app"

    ta_prod = encode("truealpha", "production", facts)
    assert ta_prod["domain"] == "truealpha.club"
    assert ta_prod["container"] == "truealpha-app"
    assert ta_prod["store_containers"] == {"postgres": "truealpha-postgres"}
    assert ta_prod["secret_paths"]["app"] == "truealpha/production/app"

    ta_staging = encode("truealpha", "staging", facts)
    assert ta_staging["domain"] == "truealpha-staging.truealpha.club"
    assert ta_staging["container"] == "truealpha-app-staging"
    assert ta_staging["store_containers"] == {"postgres": "truealpha-postgres-staging"}
    assert ta_staging["secret_paths"]["app"] == "truealpha/staging/app"


def test_canary_todo_and_two_env_contract() -> None:
    facts = load_facts(FACTS_PATH)

    with pytest.raises(ValueError, match="unknown environment"):
        encode("canary", "preview", facts)

    canary_staging = encode("canary", "staging", facts)
    assert canary_staging["domain"] == "todo-staging.zitian.party"
    assert canary_staging["container"] == "canary-app-staging"
    assert canary_staging["s3_target"] == "s3-staging.in.zitian.party/canary-todo"

    canary_prod = encode("canary", "production", facts)
    assert canary_prod["domain"] == "todo.zitian.party"
    assert canary_prod["container"] == "canary-app"
    assert canary_prod["s3_target"] == "s3.in.zitian.party/canary-todo"

    canary_vps = encode("canary_vps", "production", facts)
    assert canary_vps["domain"] == "todo-vps.zitian.party"
    assert canary_vps["container"] == "canary_vps-app"
    assert canary_vps["s3_target"] == "s3.in.zitian.party/canary-vps"


def test_collision_is_rejected() -> None:
    facts = copy.deepcopy(load_facts(FACTS_PATH))
    facts["apps"]["portal"]["label"] = "report"
    with pytest.raises(ValueError, match="name collision"):
        build_names_table(facts)


def test_shared_collisions_are_rejected() -> None:
    facts = copy.deepcopy(load_facts(FACTS_PATH))
    facts["shared"]["analytics"]["internal_label"] = facts["shared"]["otlp"]["internal_label"]
    with pytest.raises(ValueError, match="duplicate shared internal_host"):
        build_names_table(facts)

    facts2 = copy.deepcopy(load_facts(FACTS_PATH))
    facts2["shared"]["otlp"]["public_label"] = "report"
    with pytest.raises(ValueError, match="public host.*collides"):
        build_names_table(facts2)


def test_names_json_matches_facts() -> None:
    import json

    facts = load_facts(FACTS_PATH)
    expected = json.dumps(build_names_table(facts), indent=2, sort_keys=False) + "\n"
    assert NAMES_PATH.read_text(encoding="utf-8") == expected
