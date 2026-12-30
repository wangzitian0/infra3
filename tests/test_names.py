from __future__ import annotations

import copy

import pytest

from lib.names import (
    build_names_table,
    decode,
    encode,
    encode_instance,
    validate_codec_bijectivity,
)
from lib.ssot import FACTS_PATH, NAMES_PATH, load_facts


def test_counts_and_round_trip() -> None:
    facts = load_facts(FACTS_PATH)
    table = build_names_table(facts)
    assert len(facts["apps"]) == 7
    assert len(table["instances"]) == 12
    assert len(table["reverse"]) == 117
    for name, coord in table["reverse"].items():
        assert decode(name, coord["kind"], facts=facts) == {**coord, "version": None}


def test_infra2_live_name_parity() -> None:
    facts = load_facts(FACTS_PATH)

    fr_prod = encode_instance("finance_report", "production", facts)
    assert fr_prod["domain"] == "report.zitian.party"
    assert fr_prod["container"] == "finance_report-app"
    assert fr_prod["store_containers"] == {
        "postgres": "finance_report-postgres",
        "redis": "finance_report-redis",
    }
    assert fr_prod["secret_paths"]["app"] == "finance_report/production/app"

    fr_staging = encode_instance("finance_report", "staging", facts)
    assert fr_staging["domain"] == "report-staging.zitian.party"
    assert fr_staging["container"] == "finance_report-app-staging"
    assert fr_staging["store_containers"] == {
        "postgres": "finance_report-postgres-staging",
        "redis": "finance_report-redis-staging",
    }
    assert fr_staging["secret_paths"]["app"] == "finance_report/staging/app"

    ta_prod = encode_instance("truealpha", "production", facts)
    assert ta_prod["domain"] == "truealpha.club"
    assert ta_prod["container"] == "truealpha-app"
    assert ta_prod["store_containers"] == {"postgres": "truealpha-postgres"}
    assert ta_prod["secret_paths"]["app"] == "truealpha/production/app"

    ta_staging = encode_instance("truealpha", "staging", facts)
    assert ta_staging["domain"] == "truealpha-staging.truealpha.club"
    assert ta_staging["container"] == "truealpha-app-staging"
    assert ta_staging["store_containers"] == {"postgres": "truealpha-postgres-staging"}
    assert ta_staging["secret_paths"]["app"] == "truealpha/staging/app"


def test_four_arg_encode_and_two_arg_decode_across_envs_and_versions() -> None:
    facts = load_facts(FACTS_PATH)

    # Preview requires an explicit vX.Y.Z version and round-trips across all separator grammars.
    with pytest.raises(ValueError, match="requires an explicit vX.Y.Z"):
        encode("canary", "preview", None, "domain", facts=facts)
    with pytest.raises(ValueError, match="vX.Y.Z"):
        encode("canary", "preview", "1.2.3", "domain", facts=facts)

    cases = [
        ("canary", "preview", "v1.2.3", "domain", "infra3-preview-v1-2-3.xiaozai.win"),
        ("canary", "staging", "v1.2.3", "domain", "infra3-staging-v1-2-3.xiaozai.win"),
        ("canary", "production", "v1.2.3", "domain", "infra3-v1-2-3.xiaozai.win"),
        ("truealpha", "production", None, "domain", "truealpha.club"),
        ("truealpha", "production", "v2.0.1", "domain", "truealpha-v2-0-1.truealpha.club"),
        ("rustfs", "preview", "v1.0.7", "internal_host", "s3-preview-v1-0-7.in.zitian.party"),
        ("canary", "preview", "v1.2.3", "container", "canary-app-preview-v1-2-3"),
        ("canary", "preview", "v1.2.3", "store:postgres", "canary-postgres-preview-v1-2-3"),
        ("canary", "preview", "v1.2.3", "volume:postgres", "canary-postgres-vol-preview-v1-2-3"),
        (
            "finance_report",
            "preview",
            "v0.4.0",
            "part:prefect",
            "finance_report-prefect-preview-v0-4-0",
        ),
        (
            "canary",
            "staging",
            "v1.2.3",
            "vault_agent:app",
            "canary-app-vault-agent-staging-v1-2-3",
        ),
        ("canary", "preview", "v1.2.3", "secret_path:app", "canary/preview/v1.2.3/app"),
        (
            "canary",
            "preview",
            "v1.2.3",
            "state_key",
            "stacks/30-apps/preview/canary/v1.2.3/terraform.tfstate",
        ),
        (
            "canary",
            "preview",
            "v1.2.3",
            "s3_target",
            "s3-staging.in.zitian.party/canary-todo-preview-v1-2-3",
        ),
        (
            "canary",
            "production",
            "v1.2.3",
            "backup_dir",
            "/srv/backup/services/canary/production/v1.2.3",
        ),
    ]
    seen_by_kind: dict[str, set[str]] = {}
    for app, env, ver, kind, expected in cases:
        actual = encode(app, env, ver, kind, facts=facts)
        assert actual == expected
        bucket = seen_by_kind.setdefault(kind, set())
        assert actual not in bucket, f"collision on {kind}: {actual}"
        bucket.add(actual)
        assert decode(actual, kind, facts=facts) == {
            "app": app,
            "env": env,
            "version": ver,
            "kind": kind,
        }

    # Wrong kind grammar fails closed instead of guessing across separators.
    with pytest.raises(KeyError):
        decode("infra3-preview-v1-2-3.xiaozai.win", "container", facts=facts)


def test_canary_todo_and_resident_table_contract() -> None:
    facts = load_facts(FACTS_PATH)

    with pytest.raises(ValueError, match="unknown environment"):
        encode_instance("canary", "preview", facts)

    canary_staging = encode_instance("canary", "staging", facts)
    assert canary_staging["domain"] == "infra3-staging.xiaozai.win"
    assert canary_staging["container"] == "canary-app-staging"
    assert canary_staging["s3_target"] == "s3-staging.in.zitian.party/canary-todo"

    canary_prod = encode_instance("canary", "production", facts)
    assert canary_prod["domain"] == "infra3.xiaozai.win"
    assert canary_prod["container"] == "canary-app"
    assert canary_prod["s3_target"] == "s3.in.zitian.party/canary-todo"

    canary_vps = encode_instance("canary_vps", "production", facts)
    assert canary_vps["domain"] == "infra3-vps.zitian.party"
    assert canary_vps["container"] == "canary_vps-app"
    assert canary_vps["s3_target"] == "s3.in.zitian.party/canary-vps"


def test_collision_is_rejected() -> None:
    facts = copy.deepcopy(load_facts(FACTS_PATH))
    facts["apps"]["portal"]["label"] = "report"
    with pytest.raises(ValueError, match="name collision"):
        build_names_table(facts)

    # Preview-suffix and volume-vs-part cross-kind collisions caught by validate_codec_bijectivity.
    assert validate_codec_bijectivity(load_facts(FACTS_PATH)) == []
    facts_prev = copy.deepcopy(load_facts(FACTS_PATH))
    facts_prev["apps"]["portal"]["label"] = "infra3-preview"
    facts_prev["apps"]["portal"]["envs"] = ["production"]
    facts_prev["apps"]["portal"]["domain"] = facts_prev["apps"]["canary"]["domain"]
    assert any("codec collision" in e for e in validate_codec_bijectivity(facts_prev))

    facts_vol = copy.deepcopy(load_facts(FACTS_PATH))
    facts_vol["apps"]["canary"]["parts"] = ["postgres-vol"]
    assert any("codec collision" in e for e in validate_codec_bijectivity(facts_vol))


def test_shared_collisions_are_rejected() -> None:
    facts = copy.deepcopy(load_facts(FACTS_PATH))
    facts["shared"]["analytics"]["internal_label"] = facts["shared"]["otlp"]["internal_label"]
    with pytest.raises(ValueError, match="duplicate shared internal_host"):
        build_names_table(facts)

    facts2 = copy.deepcopy(load_facts(FACTS_PATH))
    facts2["shared"]["otlp"]["public_label"] = "report"
    del facts2["shared"]["otlp"]["domain"]  # onto the domain that serves `report`
    with pytest.raises(ValueError, match="public host.*collides"):
        build_names_table(facts2)


def test_names_json_matches_facts() -> None:
    import json

    facts = load_facts(FACTS_PATH)
    expected = json.dumps(build_names_table(facts), indent=2, sort_keys=False) + "\n"
    assert NAMES_PATH.read_text(encoding="utf-8") == expected


def test_issue162_shared_preview_collision_and_slashes_rejected() -> None:
    base = load_facts(FACTS_PATH)

    # shared entry colliding with preview internal_host naming must fail codec bijectivity.
    facts_prev = copy.deepcopy(base)
    facts_prev["shared"]["s3_preview"] = {
        "at": "data00",
        "port": 9000,
        "internal_label": "s3-preview-v0-0-0",
    }
    assert any("codec collision" in e for e in validate_codec_bijectivity(facts_prev))

    # '/' inside keys, labels, stores, or parts must fail both build_names_table and bijectivity.
    mutations = [
        lambda f: f["apps"].__setitem__("bad/app", copy.deepcopy(f["apps"]["canary"])),
        lambda f: f["shared"].__setitem__(
            "bad/svc", {"at": "data00", "port": 9999, "internal_label": "badsvc"}
        ),
        lambda f: f["apps"]["canary"].__setitem__("label", "bad/label"),
        lambda f: f["apps"]["rustfs"].__setitem__("internal_label", "bad/int"),
        lambda f: f["apps"]["canary"]["stores"].append("bad/store"),
        lambda f: f["apps"]["canary"].setdefault("parts", []).append("bad/part"),
    ]
    for mutate in mutations:
        bad = copy.deepcopy(base)
        mutate(bad)
        with pytest.raises(ValueError, match="must not contain '/'"):
            build_names_table(bad)
        assert any("must not contain '/'" in e for e in validate_codec_bijectivity(bad))
