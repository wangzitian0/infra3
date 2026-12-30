"""Tests for Batch 4 laws (R-006, R-008, R-009, R-015, R-016) on the 3-pillar engine."""

from __future__ import annotations

import copy
from pathlib import Path

import pytest
import z3

from formal.engine import (
    PREDICATES,
    build_axioms,
    load_laws,
    load_priors,
    load_ratchet,
    prove_laws,
    prove_theorems,
    validate_laws,
    validate_priors,
    verify_repo,
)
from formal.engine.paths import REPO_ROOT
from formal.model.extractors.compose_and_stack import load_r015_ratified_sdk_keys
from formal.model.extractors.env_deploy import _env_keys, _parse
from formal.model.extractors.env_sdk import load_sdk_contract
from formal.model.specs.rescue_net import zero_client_browser_rescue_ok
from formal.model.world import build_world
from lib.ssot import FACTS_PATH, load_facts


@pytest.mark.proof
def test_batch4_laws_prove_consistent_and_theorems_non_vacuous() -> None:
    facts, priors, laws = load_facts(FACTS_PATH), load_priors(), load_laws()
    assert validate_priors(priors) == []
    assert validate_laws(laws, facts=facts, priors=priors) == []

    by_id = {law["id"]: law for law in laws}
    assert by_id["R-006"]["status"] == "Deprecated"
    assert by_id["R-006"]["superseded_by"] == "R-001"
    assert by_id["R-006"].get("predicate") is None
    for lid in ("R-008", "R-009", "R-015", "R-016"):
        assert by_id[lid]["status"] == "Confirmed"

    pr = prove_laws(laws, facts=facts, priors=priors)
    assert pr.consistent is True and pr.errors == []
    tp = prove_theorems(laws, facts=facts, priors=priors)
    assert len(tp) == 9
    for tid in (
        "F-R008-ZERO-CLIENT-MOBILE-RESCUE-NO-VPN",
        "F-R009-VPS-SEVEN-DAY-DISCONNECT-AUTONOMY",
        "F-STRATA-UPPER-CRASH-LOWER-UNAFFECTED",
    ):
        assert tp[tid]["proven"] is True
        assert tp[tid]["vacuous"] is False
        assert tp[tid]["dead_weight_laws"] == []


def test_batch4_counterexample_traps_caught() -> None:
    laws, facts, priors = load_laws(), load_facts(FACTS_PATH), load_priors()
    cases = [
        ("b4_t1_", "r008_zero_client_browser_ops", lambda w: w.entry_only_identity_count >= 1),
        ("b4_t2_", "r009_single_center_vps_decoupled", lambda w: w.home_runtime_depends_on_vps),
        (
            "b4_t3_",
            "r016_replaceability_and_rebuild",
            lambda w: w.dokploy_provider_outside_stack_module > 0,
        ),
    ]
    for prefix, pred, trap in cases:
        w = build_world(prefix)
        s = z3.Solver()
        s.add(*build_axioms(w, facts=facts, priors=priors, laws=laws))
        s.add(PREDICATES[pred](w), trap(w))
        assert s.check() == z3.unsat


def test_batch4_params_bounds_enforced_by_pydantic() -> None:
    bad_laws = copy.deepcopy(load_laws())
    by_id = {law["id"]: law for law in bad_laws}
    by_id["R-008"]["params"]["rescue_browser_app_count"] = 4
    by_id["R-009"]["params"]["min_vps_offline_autonomy_days"] = 3
    by_id["R-015"]["params"]["sdk_contract_env_var_count"] = 8
    by_id["R-016"]["params"]["max_component_swap_touch_points"] = 3
    by_id["R-016"]["params"]["max_platform_swap_exceptions"] = 4
    by_id["R-016"]["params"]["max_external_rebuild_sources"] = 4
    errs = validate_laws(bad_laws, facts=load_facts(FACTS_PATH), priors=load_priors())
    for key in (
        "rescue_browser_app_count",
        "min_vps_offline_autonomy_days",
        "sdk_contract_env_var_count",
        "max_component_swap_touch_points",
        "max_platform_swap_exceptions",
        "max_external_rebuild_sources",
    ):
        assert any(key in e for e in errs), f"missing validation error for {key}"


def test_five_accounts_with_multiple_bots_is_sat() -> None:
    laws, facts, priors = load_laws(), load_facts(FACTS_PATH), load_priors()
    w = build_world("five_")
    s = z3.Solver()
    s.add(*build_axioms(w, facts=facts, priors=priors, laws=laws))
    for law in laws:
        if law.get("status") == "Confirmed":
            s.add(PREDICATES[law["predicate"]](w))
    s.add(
        w.owner_identity_count == 1,
        w.judicial_identity_count == 1,
        w.bot_identity_count == 3,
        w.entry_only_identity_count == 0,
        w.total_identity_count == 5,
    )
    assert s.check() == z3.sat


def test_non_cloudflare_https_idp_satisfies_zero_client_rescue_sat() -> None:
    laws, facts, priors = load_laws(), load_facts(FACTS_PATH), load_priors()
    w = build_world("nocf_")
    s = z3.Solver()
    s.add(*build_axioms(w, facts=facts, priors=priors, laws=laws))
    s.add(
        z3.Not(w.gw_up),
        z3.Not(w.cf_up),
        z3.Not(w.host_outbound_cf),
        w.inbound_wan_port_count == 0,
        w.alt_https_idp_rescue_up,
        z3.Not(w.access_bypass_outside_vnc_ws),
        z3.Not(w.cf_rescue_unauthed_exposed),
        PREDICATES["r008_zero_client_browser_ops"](w),
        zero_client_browser_rescue_ok(w),
    )
    assert s.check() == z3.sat


@pytest.mark.proof
def test_r006_r008_r009_r015_r016_hcl2_and_strict_ast_checks(tmp_path: Path) -> None:
    facts, laws, ratchet = load_facts(FACTS_PATH), load_laws(), load_ratchet()

    # Live repo (with PR #51 stacks/10-base and modules/stack) passes all Batch 4 checks.
    sdk, sdk_errs = load_sdk_contract(REPO_ROOT)
    assert sdk_errs == [] and sdk is not None
    ratified_keys, r015_errs = load_r015_ratified_sdk_keys()
    assert r015_errs == []
    must_sdk_keys = sorted(
        ratified_keys
        | {n for n, f in sdk.fields.items() if f["required"] or f["group"] == "runtime_identity"}
    )
    declared_sdk_keys, _ = _env_keys(
        _parse(REPO_ROOT / "modules" / "stack" / "variables.tf"), ("sdk_env",)
    )
    assert set(must_sdk_keys) <= declared_sdk_keys
    vr_live = verify_repo(facts, laws, ratchet)
    assert vr_live.hard_errors == []
    for prefix in (
        "R-008 [V-M2-05]:",
        "R-009 [V-M2-01]:",
        "R-015 [V-M2-07]:",
        "R-016 [V-M2-07]:",
    ):
        assert any(msg.startswith(prefix) for msg in vr_live.passed_checks), f"missing {prefix}"
    for assumed_prefix in (
        "R-008 [V-M1-01]:",
        "R-015 [V-M2-01]:",
        "R-016 [V-M2-04]:",
    ):
        assert any(
            msg.startswith(assumed_prefix) for msg in vr_live.assumed_checks
        ), f"expected ASSUMED for {assumed_prefix}"
        assert not any(msg.startswith(assumed_prefix) for msg in vr_live.passed_checks)

    (tmp_path / "scripts").mkdir()
    login_sh = tmp_path / "scripts" / "login.sh"
    login_sh.write_text('export ENTRY_EMAIL="placeholder"\n')
    assert any(
        e.startswith("R-001 ") and "entry_email" in e
        for e in verify_repo(facts, laws, ratchet, root=tmp_path).hard_errors
    )
    login_sh.unlink()

    base_dir = tmp_path / "stacks" / "10-base"
    base_dir.mkdir(parents=True)
    ok_tf = base_dir / "access.tf"
    ok_tf.write_text(
        'resource "cloudflare_zero_trust_access_application" "pve" {\n'
        '  policies = [{ decision = "bypass", include = [{ everyone = {} }] }]\n'
        '  path = "^/api2/json/nodes/[^/]+/(qemu|lxc)/[0-9]+/vncwebsocket$"\n'
        "}\n"
        'resource "cloudflare_zero_trust_access_application" "ci" {\n'
        '  policies = [{ decision = "non_identity", include = [{ service_token = {} }] }]\n'
        "}\n"
        'resource "cloudflare_zero_trust_access_application" "ci_concat" {\n'
        '  policies = [{ decision = "non_identity", '
        "include = concat(true ? [{ service_token = { token_id = var.id } }] : [], []) }]\n"
        "}\n"
    )
    assert not any(
        e.startswith("R-008 ") for e in verify_repo(facts, laws, ratchet, root=tmp_path).hard_errors
    )

    # Bypass spoof via name and non_identity spoof via exclude/name both MUST FAIL.
    ok_tf.write_text(
        'resource "cloudflare_zero_trust_access_application" "spoof_vnc" {\n'
        '  name = "^/api2/json/nodes/[^/]+/(qemu|lxc)/[0-9]+/vncwebsocket$"\n'
        '  policies = [{ decision = "bypass", include = [{ everyone = {} }] }]\n'
        "}\n"
        'resource "cloudflare_zero_trust_access_application" "spoof_st" {\n'
        '  policies = [{ decision = "non_identity", exclude = [{ service_token = {} }] }]\n'
        "}\n"
        'resource "cloudflare_zero_trust_access_application" "spoof_concat" {\n'
        '  policies = [{ decision = "non_identity", '
        "exclude = concat([{ service_token = { token_id = var.id } }], []) }]\n"
        "}\n"
    )
    r08_spoof = [
        e for e in verify_repo(facts, laws, ratchet, root=tmp_path).hard_errors
        if e.startswith("R-008 ")
    ]
    assert any("unrestricted_bypass" in e for e in r08_spoof)
    assert any("non_identity_without_service_token" in e for e in r08_spoof)

    bad_facts = copy.deepcopy(facts)
    bad_facts["flows"].append({"from": "prod00", "to": "vps00", "ports": [5432], "enabled": True})
    for fl in bad_facts["flows"]:
        if fl.get("from") == "vps00":
            fl["enabled"] = True
            break
    bad_facts["shared"]["analytics"]["at"] = "vps00"
    r09 = [
        e for e in verify_repo(bad_facts, laws, ratchet, root=tmp_path).hard_errors
        if e.startswith("R-009 ")
    ]
    assert any("prod00->vps00" in e for e in r09)
    assert any("before R-028 ratification" in e for e in r09)
    assert any("shared 'analytics'" in e for e in r09)

    svc_dir = tmp_path / "services" / "portal"
    svc_dir.mkdir(parents=True)
    (svc_dir / "compose.yaml").write_text(
        "services:\n  auth:\n    image: ghcr.io/goauthentik/server:2025\n"
    )
    mod_dir = tmp_path / "modules" / "stack"
    mod_dir.mkdir(parents=True)
    (mod_dir / "main.tf").write_text('locals { env = { PORT = "8000" } }\n')
    vr15 = verify_repo(facts, laws, ratchet, root=tmp_path)
    assert any(e.startswith("R-015 ") and "authentik" in e for e in vr15.hard_errors)
    assert any(e.startswith("R-015 ") and "missing=" in e for e in vr15.hard_errors)

    (svc_dir / "compose.yaml").write_text("services:\n  web:\n    image: nginx\n")
    env_no_port = "\n".join(f'  {t} = "x"' for t in must_sdk_keys if t != "PORT")
    (mod_dir / "main.tf").write_text(f"locals {{\n{env_no_port}\n}}\n")
    assert any(
        e.startswith("R-015 ") and "['PORT']" in e
        for e in verify_repo(facts, laws, ratchet, root=tmp_path).hard_errors
    )

    # Dropping a ratified R-015 key (S3_ENDPOINT) from variables.tf must fail R-015 even if
    # rendered_env matches variables.tf.
    (mod_dir / "variables.tf").write_text(
        'variable "compose_stacks" {\n'
        "  type = map(object({\n"
        "    sdk_env = optional(object({\n"
        + "\n".join(f"      {t} = optional(string)" for t in must_sdk_keys if t != "S3_ENDPOINT")
        + "\n    }))\n"
        "  }))\n"
        "}\n"
    )
    env_no_s3 = "\n".join(f'  {t} = "x"' for t in must_sdk_keys if t != "S3_ENDPOINT")
    (mod_dir / "main.tf").write_text(
        f'provider "dokploy" {{}}\nlocals {{\n  rendered_env = {{\n{env_no_s3}\n  }}\n}}\n'
    )
    assert any(
        e.startswith("R-015 ") and "omits required SDK keys" in e and "S3_ENDPOINT" in e
        for e in verify_repo(facts, laws, ratchet, root=tmp_path).hard_errors
    )

    # A key declared in variables.tf sdk_env but omitted from rendered_env must fail R-015.
    (mod_dir / "variables.tf").write_text(
        'variable "compose_stacks" {\n'
        "  type = map(object({\n"
        "    sdk_env = optional(object({\n"
        + "\n".join(f"      {t} = optional(string)" for t in (*must_sdk_keys, "S3_REGION"))
        + "\n    }))\n"
        "  }))\n"
        "}\n"
    )
    env_all = "\n".join(f'  {t} = "x"' for t in must_sdk_keys)
    (mod_dir / "main.tf").write_text(
        f'provider "dokploy" {{}}\nlocals {{\n  rendered_env = {{\n{env_all}\n  }}\n}}\n'
    )
    assert any(
        e.startswith("R-015 ") and "S3_REGION" in e
        for e in verify_repo(facts, laws, ratchet, root=tmp_path).hard_errors
    )
    (mod_dir / "variables.tf").unlink()

    # Partial root with production.json lacking apps.canary must still enforce R-015 keys.
    (tmp_path / "production.json").write_text('{"apps": {}}\n')
    (mod_dir / "main.tf").write_text('provider "dokploy" {}\nlocals { rendered_env = {} }\n')
    assert any(
        e.startswith("R-015 ") and "missing=" in e
        for e in verify_repo(facts, laws, ratchet, root=tmp_path).hard_errors
    )
    (tmp_path / "production.json").unlink()

    # Invalid HCL in modules/stack returns FAIL (never uncaught exception).
    (mod_dir / "main.tf").write_text("locals { broken = [\n")
    assert any(
        e.startswith("R-016 ") and "parse error" in e.lower()
        for e in verify_repo(facts, laws, ratchet, root=tmp_path).hard_errors
    )

    leak_dir = tmp_path / "stacks" / "30-apps"
    leak_dir.mkdir(parents=True)
    (leak_dir / "bad.tf").write_text(
        'terraform { required_providers { dokploy = { source = "a/b" } } }\n'
    )
    assert any(
        e.startswith("R-016 ") and "outside modules/stack/" in e
        for e in verify_repo(facts, laws, ratchet, root=tmp_path).hard_errors
    )
    (leak_dir / "bad.tf").write_text('# resource "dokploy_application" "comment" {}\n')
    env_all = "\n".join(f'  {t} = "x"' for t in must_sdk_keys)
    (mod_dir / "main.tf").write_text(
        f'provider "dokploy" {{}}\nlocals {{\n{env_all}\n  cfg = "configs:\\n  x: $$FOO"\n}}\n'
    )
    vr_ok = verify_repo(facts, laws, ratchet, root=tmp_path)
    assert not any(e.startswith("R-015 ") or e.startswith("R-016 ") for e in vr_ok.hard_errors)
