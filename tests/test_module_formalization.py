"""Regression tests for MOD-01..08 6-facet contracts, stratified poset, and 7/7 plan checks."""

from __future__ import annotations

import copy
import shutil
from pathlib import Path

import pytest

from formal.engine.laws import load_laws, load_ratchet
from formal.engine.modules import (
    REQUIRED_MODULES,
    compute_stratum_poset,
    load_modules,
    validate_modules_doc,
)
from formal.engine.paths import FACTS_PATH, REPO_ROOT, load_facts
from formal.engine.priors import load_priors
from formal.engine.verify import COVERED_PLAN_STACKS, verify_repo, verify_stack_plan
from tests.pinned_copy import pin_canary_to_production


def _copy_minimal_repo(dst: Path) -> None:
    for rel in ("facts.yaml", "names.json", "production.json", "RUNBOOK.md"):
        shutil.copy2(REPO_ROOT / rel, dst / rel)
    for d in ("stacks", "modules", "services", "hosts", "scripts", ".github", "formal", "lib"):
        shutil.copytree(
            REPO_ROOT / d,
            dst / d,
            ignore=shutil.ignore_patterns("__pycache__", ".terraform", "*.pyc"),
        )
    pin_canary_to_production(dst)


def test_modules_yaml_covers_all_eight_modules_and_valid_poset() -> None:
    doc = load_modules()
    assert validate_modules_doc(doc) == []
    assert {u["module"] for u in doc["units"]} == REQUIRED_MODULES
    poset = compute_stratum_poset(doc)
    assert "MOD-01" in poset["MOD-04.edge"]
    assert "MOD-04.ctrl" not in poset["MOD-04.edge"]
    assert "MOD-04.ctrl" not in poset["MOD-06.vps"]
    assert "MOD-05.obs" not in poset["MOD-06.prod"]
    assert "MOD-02" in poset["MOD-03"]

    bad_cycle = copy.deepcopy(doc)
    bad_cycle["strata"]["L0_Cloud"]["below"] = ["L3_HomeCtrl"]
    assert any("cycle" in e for e in validate_modules_doc(bad_cycle))


@pytest.mark.proof
def test_r016_stratified_poset_breakages_fail_closed(tmp_path: Path) -> None:
    from formal.engine.registry import RepoIR
    from formal.model.modules_ir import extract_module_contracts

    facts, laws, priors, ratchet = (
        load_facts(FACTS_PATH),
        load_laws(),
        load_priors(),
        load_ratchet(),
    )
    _copy_minimal_repo(tmp_path)

    # First verify each R-016 mutation in isolation against extract_module_contracts.
    bad_dep = tmp_path / "stacks" / "10-base" / "bad_dep.tf"
    bad_dep.write_text(
        'provider "vault" {\n  address = "http://bao.in.zitian.party:8200"\n}\n',
        encoding="utf-8",
    )
    ir_edge = RepoIR(facts=copy.deepcopy(facts), priors=priors)
    extract_module_contracts(ir_edge, root=tmp_path, laws=laws)
    assert ("MOD-04.edge", "MOD-04.ctrl") in ir_edge.unit_edges_by_kind["unit_converge_dep"]
    bad_dep.unlink()

    vps_dir = tmp_path / "services" / "canary_vps"
    vps_dir.mkdir(parents=True)
    vps_compose = vps_dir / "compose.yaml"
    vps_compose.write_text(
        "services:\n  app:\n    image: example:v1.0.0\n"
        "    environment:\n      VAULT_ADDR: http://bao.in.zitian.party:8200\n",
        encoding="utf-8",
    )
    ir_vps = RepoIR(facts=copy.deepcopy(facts), priors=priors)
    extract_module_contracts(ir_vps, root=tmp_path, laws=laws)
    assert ("MOD-06.vps", "MOD-04.ctrl") in ir_vps.unit_edges_by_kind["unit_run_dep"]
    vps_compose.unlink()

    canary = tmp_path / "services" / "canary" / "compose.yaml"
    orig_canary = canary.read_text(encoding="utf-8")
    canary.write_text(
        orig_canary.replace(
            "depends_on:\n      vault-agent:",
            "depends_on:\n      signoz:\n        condition: service_healthy\n      vault-agent:",
            1,
        ),
        encoding="utf-8",
    )
    ir_obs = RepoIR(facts=copy.deepcopy(facts), priors=priors)
    extract_module_contracts(ir_obs, root=tmp_path, laws=laws)
    assert ("MOD-06.prod", "MOD-05.obs") in ir_obs.unit_edges_by_kind["unit_run_dep"]

    # Re-apply the non-overlapping mutations together for a single end-to-end verify_repo check.
    bad_dep.write_text(
        'provider "vault" {\n  address = "http://bao.in.zitian.party:8200"\n}\n',
        encoding="utf-8",
    )
    vps_compose.write_text(
        "services:\n  app:\n    image: example:v1.0.0\n"
        "    environment:\n      VAULT_ADDR: http://bao.in.zitian.party:8200\n",
        encoding="utf-8",
    )
    vr = verify_repo(facts, laws, ratchet, root=tmp_path)
    r16 = [e for e in vr.hard_errors if e.startswith("R-016 [V-M2-07]:")]
    assert r16, vr.hard_errors
    assert any(
        edge in r16[0]
        for edge in (
            "unit_converge_dep[MOD-04.edge->MOD-04.ctrl]",
            "unit_run_dep[MOD-06.vps->MOD-04.ctrl]",
            "unit_run_dep[MOD-06.prod->MOD-05.obs]",
        )
    ), r16[0]


@pytest.mark.proof
def test_verifier_without_env_i_fails_r017(tmp_path: Path) -> None:
    _copy_minimal_repo(tmp_path)
    wrapper = tmp_path / ".github" / "actions" / "iac" / "run_iac_stack.sh"
    wrapper.write_text(
        wrapper.read_text(encoding="utf-8").replace("env -i \\", "\\", 1),
        encoding="utf-8",
    )
    vr = verify_repo(load_facts(FACTS_PATH), load_laws(), load_ratchet(), root=tmp_path)
    assert any(
        e.startswith("R-017 [V-M1-01]:") and "verifier_clean_env_isolated" in e
        for e in vr.hard_errors
    )


@pytest.mark.proof
def test_extra_ci_secret_and_clean_o1_convergence(tmp_path: Path) -> None:
    _copy_minimal_repo(tmp_path)
    iac = tmp_path / ".github" / "workflows" / "iac.yml"
    orig = iac.read_text(encoding="utf-8")

    # +1 non-allowlist secret breaks the R-013 ratchet immediately.
    iac.write_text(
        orig + "\n# extra: ${{ secrets.PROD_NEWAPP_ROLE_ID }}\n",
        encoding="utf-8",
    )
    vr_bad = verify_repo(load_facts(FACTS_PATH), load_laws(), load_ratchet(), root=tmp_path)
    assert any(e.startswith("R-013 [V-M2-05]:") for e in vr_bad.hard_errors)

    # Cleaned O(1) bootstrap workflows with zero pre-merge write creds prove V-M2-05!
    # Watchdog report workflow uses zero production write secrets (satisfies R-022 too).
    wd = tmp_path / ".github" / "workflows" / "watchdog.yml"
    if wd.is_file():
        wd.write_text(
            wd.read_text(encoding="utf-8").replace(
                "${{ secrets.WATCHDOG_REPORT_CONFIG_JSON }}", '""'
            ),
            encoding="utf-8",
        )
    # The drift check and the plan job it shares with iac.yml converge with it.
    for name in ("drift.yml", "iac-plan.yml"):
        (tmp_path / ".github" / "workflows" / name).unlink()
    header = orig.split("jobs:", 1)[0].replace(
        "  pull_request:\n", "  pull_request:\n", 1
    )
    iac.write_text(
        header
        + "jobs:\n"
        + "  validate:\n    runs-on: ubuntu-latest\n    timeout-minutes: 15\n"
        + "    steps:\n      - run: |\n"
        + "          if true; then\n"
        + "            prod_pin_changed=\"true\"\n"
        + "          fi\n"
        + "          if printf '%s\\n' \"$f\" | grep -qE '^production\\.json$'; then\n"
        + "            prod_pin_changed=\"true\"\n"
        + "          fi\n"
        + "          if printf '%s\\n' \"$f\" | grep -qE '^(production\\.json$|stacks/|"
        + "modules/|services/|facts\\.yaml$|names\\.json$|formal/|lib/|pyproject\\.toml$|"
        + "\\.github/actions/iac/|\\.github/workflows/iac\\.yml$)'; then\n"
        + "            prod_pr_plan=\"true\"\n"
        + "          fi\n"
        + "      - if: always()\n"
        + "        run: ./scripts/run_iac_stack.sh preview-teardown\n"
        + "  plan_production_pr:\n    needs: [validate]\n    runs-on: ubuntu-latest\n"
        + "    env:\n      PR_BRANCH_HEAD_SHA: ${{ github.event.pull_request.head.sha }}\n"
        + "    steps:\n      - run: echo PR_HEAD_SHA=x pyproject.toml facts.yaml names.json "
        + "formal lib\n"
        + "  iac_gate:\n    needs: [validate, plan_production_pr]\n"
        + "    if: always() && github.event_name == 'pull_request'\n"
        + "    runs-on: ubuntu-latest\n    steps:\n      - run: |\n"
        + "          [ \"$VALIDATE_RESULT\" != \"success\" ] && exit 1\n"
        + "          [ \"$PROD_PR_PLAN\" = \"true\" ] && [ \"$PLAN_RESULT\" != \"success\" ]"
        + " && exit 1\n"
        + "  preview:\n    if: github.ref == 'refs/heads/main'\n"
        + "    environment: preview\n"
        + "    runs-on: ubuntu-latest\n"
        + "    timeout-minutes: 15\n"
        + "    steps:\n      - run: echo ok\n"
        + "      - if: always()\n"
        + "        run: ./scripts/run_iac_stack.sh preview-teardown\n"
        + "  train:\n    needs: [preview]\n"
        + "    if: needs.preview.outputs.manifest != ''\n"
        + "    runs-on: ubuntu-latest\n"
        + "    permissions:\n      contents: write\n"
        + "    steps:\n      - run: python3 .github/actions/iac/train.py issue\n"
        + "  staging:\n    if: github.ref == 'refs/heads/main'\n"
        + "    environment: staging\n"
        + "    runs-on: ubuntu-latest\n"
        + "    steps:\n"
        + "      - run: |\n"
        + "          for host in \"dokploy.${domain}\" \"dokploy-tcp.${domain}\"; do\n"
        + "            code=$(curl -s -o /dev/null -w '%{http_code}' "
        + "-H \"CF-Access-Client-Id: $ID\" -H \"CF-Access-Client-Secret: $SEC\" "
        + "\"https://${host}/\")\n"
        + "            case \"$code\" in 302|403) ;; *) exit 1 ;; esac\n"
        + "          done\n"
        + "  production:\n"
        + "    if: github.ref == 'refs/heads/main' && "
        + "needs.validate.outputs.prod_pin_changed == 'true'\n"
        + "    concurrency:\n"
        + "      group: iac-production-${{ inputs.action }}-${{ github.run_id }}\n"
        + "      cancel-in-progress: false\n"
        + "    environment: production\n"
        + "    runs-on: ubuntu-latest\n"
        + "    env:\n      OP_TOKEN: ${{ secrets.OP_SERVICE_ACCOUNT_TOKEN }}\n"
        + "    steps:\n"
        + "      - run: REQUIRE_PR_CHANGESET_MATCH=\"1\" GITHUB_COMMIT_SHA=\"$SHA\" "
        + "apply stacks/10-base x\n"
        + "      - run: REQUIRE_PR_CHANGESET_MATCH=\"1\" GITHUB_COMMIT_SHA=\"$SHA\" "
        + "apply stacks/10-base/nodes x\n"
        + "      - run: REQUIRE_PR_CHANGESET_MATCH=\"1\" GITHUB_COMMIT_SHA=\"$SHA\" "
        + "apply stacks/15-secrets/prod x\n"
        + "      - run: REQUIRE_PR_CHANGESET_MATCH=\"1\" GITHUB_COMMIT_SHA=\"$SHA\" "
        + "apply stacks/20-platform x\n"
        + "      - run: REQUIRE_PR_CHANGESET_MATCH=\"1\" GITHUB_COMMIT_SHA=\"$SHA\" "
        + "apply stacks/30-apps/production x\n",
        encoding="utf-8",
    )
    (tmp_path / "formal" / "pinned" / "live_env_keys.json").write_text(
        '{"schema_version": 1, "observed_on": "2026-12-26", '
        '"source": "synthetic O(1) convergence test", '
        '"github_environment_secrets": {"preview": [], "production": ["OP_SERVICE_ACCOUNT_TOKEN"], '
        '"production-plan": [], "staging": [], "watchdog": []}}\n',
        encoding="utf-8",
    )
    vr_ok = verify_repo(
        load_facts(FACTS_PATH), load_laws(), load_ratchet(), root=tmp_path, priors=load_priors()
    )
    assert vr_ok.hard_errors == []
    assert any(m.startswith("R-013 [V-M2-05]:") for m in vr_ok.passed_checks)
    assert any(m.startswith("R-017 [V-M2-05]:") for m in vr_ok.passed_checks)


def test_all_seven_stack_dirs_covered_by_plan_verifier() -> None:
    expected = {
        "stacks/00-foundation",
        "stacks/10-base",
        "stacks/10-base/nodes",
        "stacks/15-secrets/prod",
        "stacks/20-platform",
        "stacks/30-apps/production",
        "stacks/30-apps/staging",
    }
    assert set(COVERED_PLAN_STACKS) == expected

    # Valid 10-base plan passes; adding dokploy_compose fails via MOD-04.edge -> MOD-04.ctrl.
    base_ok = {
        "planned_values": {
            "root_module": {
                "resources": [
                    {
                        "address": "cloudflare_dns_record.tunnel_cnames[\"dokploy_ui\"]",
                        "type": "cloudflare_dns_record",
                        "name": "tunnel_cnames",
                        "values": {"name": "dokploy.zitian.party"},
                    },
                    {
                        "address": "cloudflare_d1_database.watchdog",
                        "type": "cloudflare_d1_database",
                        "name": "watchdog",
                        "values": {"name": "infra3-watchdog"},
                    },
                    {
                        "address": "cloudflare_workers_script.watchdog[0]",
                        "type": "cloudflare_workers_script",
                        "name": "watchdog",
                        "values": {
                            "script_name": "infra3-watchdog",
                            "bindings": [
                                {"type": "d1", "name": "WATCHDOG_DB", "id": "d1"},
                                {
                                    "type": "plain_text",
                                    "name": "WATCHDOG_HEARTBEATS_JSON",
                                    "text": (
                                        '[{"environment":"production",'
                                        '"name":"platform-alerting-probes",'
                                        '"intervalSeconds":60,"missMultiplier":3,'
                                        '"maxAgeSeconds":180}]'
                                    ),
                                },
                            ],
                        },
                    },
                    {
                        "address": "cloudflare_workers_script_subdomain.watchdog[0]",
                        "type": "cloudflare_workers_script_subdomain",
                        "name": "watchdog",
                        "values": {"script_name": "infra3-watchdog"},
                    },
                    {
                        "address": "cloudflare_workers_cron_trigger.watchdog[0]",
                        "type": "cloudflare_workers_cron_trigger",
                        "name": "watchdog",
                        "values": {"schedules": [{"cron": "*/5 * * * *"}]},
                    },
                ]
            }
        },
        "resource_changes": [],
    }
    assert verify_stack_plan("stacks/10-base", base_ok).status == "PASS"
    base_no_cron = copy.deepcopy(base_ok)
    base_no_cron["planned_values"]["root_module"]["resources"] = [
        r
        for r in base_no_cron["planned_values"]["root_module"]["resources"]
        if r["type"] != "cloudflare_workers_cron_trigger"
    ]
    res_no_cron = verify_stack_plan("stacks/10-base", base_no_cron)
    assert res_no_cron.status == "FAIL"
    assert any("R-022 [V-M2-09]:" in e for e in res_no_cron.errors)
    base_bad = copy.deepcopy(base_ok)
    base_bad["planned_values"]["root_module"]["resources"].append(
        {"address": "dokploy_compose.leak", "type": "dokploy_compose", "name": "leak", "values": {}}
    )
    res_base_bad = verify_stack_plan("stacks/10-base", base_bad)
    assert res_base_bad.status == "FAIL"
    assert any("non_cloud_edge_resource(dokploy_compose)" in e for e in res_base_bad.errors)

    # Valid 20-platform plan (real dokploy_compose dict env + raw.compose_file) passes.
    plat_ok = {
        "planned_values": {
            "root_module": {
                "resources": [
                    {
                        "address": 'module.platform.dokploy_compose.stack["otlp"]',
                        "type": "dokploy_compose",
                        "name": "stack",
                        "values": {
                            "env": {"PUBLIC_DOMAIN": "signoz.zitian.party"},
                            "raw": {"compose_file": "services:\n  otlp:\n    image: alpine:3.20\n"},
                        },
                    }
                ]
            }
        },
        "resource_changes": [],
    }
    assert verify_stack_plan("stacks/20-platform", plat_ok).status == "PASS"
    plat_bad = copy.deepcopy(plat_ok)
    plat_bad["planned_values"]["root_module"]["resources"][0]["values"]["env"] = {
        "SIGNOZ_JWT_SECRET": "plaintext"
    }
    assert verify_stack_plan("stacks/20-platform", plat_bad).status == "FAIL"
    # Missing raw block, legacy compose_file_content, or string env must fail closed.
    for bad_vals in (
        {"env": {"PUBLIC_DOMAIN": "signoz.zitian.party"}},
        {"env": {"PUBLIC_DOMAIN": "signoz.zitian.party"}, "compose_file_content": "services: {}"},
        {"env": "PUBLIC_DOMAIN=signoz.zitian.party\n", "raw": {"compose_file": "services: {}"}},
    ):
        bad_p = copy.deepcopy(plat_ok)
        bad_p["planned_values"]["root_module"]["resources"][0]["values"] = bad_vals
        assert verify_stack_plan("stacks/20-platform", bad_p).status == "FAIL"

    # Staging mounting prod data fails R-011; nodes registering vps00 fails R-016.
    stg_bad = {
        "planned_values": {
            "root_module": {
                "resources": [
                    {
                        "address": 'module.staging_apps.dokploy_compose.stack["rustfs_staging"]',
                        "type": "dokploy_compose",
                        "name": "stack",
                        "values": {
                            "env": {"DATA_PATH": "/srv/rustfs/data"},
                            "raw": {"compose_file": "services:\n  s3:\n    image: alpine:3.20\n"},
                        },
                    }
                ]
            }
        },
        "resource_changes": [],
    }
    assert verify_stack_plan("stacks/30-apps/staging", stg_bad).status == "FAIL"
    nodes_bad = {
        "planned_values": {
            "root_module": {
                "resources": [
                    {
                        "address": 'module.worker_nodes.dokploy_server.node["vps00"]',
                        "type": "dokploy_server",
                        "name": "node",
                        "values": {"ip_address": "vps00.in.zitian.party"},
                    }
                ]
            }
        },
        "resource_changes": [],
    }
    assert verify_stack_plan("stacks/10-base/nodes", nodes_bad).status == "FAIL"

    # Real modules/stack helper types (tls_private_key, dokploy_deployment) pass on 10-base/nodes.
    nodes_ok = {
        "planned_values": {
            "root_module": {
                "resources": [
                    {
                        "address": "module.worker_nodes.tls_private_key.deploy[0]",
                        "type": "tls_private_key",
                        "name": "deploy",
                        "values": {},
                    },
                    {
                        "address": 'module.worker_nodes.dokploy_deployment.redeploy["n"]',
                        "type": "dokploy_deployment",
                        "name": "redeploy",
                        "values": {},
                    },
                ]
            }
        },
        "resource_changes": [],
    }
    assert verify_stack_plan("stacks/10-base/nodes", nodes_ok).status == "PASS"

    # Empty plans fail closed on all 7 stacks (no GREEN-WHILE-EMPTY).
    for stack in expected:
        assert verify_stack_plan(stack, {}).status == "FAIL", f"{stack} accepted empty plan"

    # Real dokploy_compose raw.compose_file cross-env leak fails staging plan check.
    stg_compose_bad = {
        "planned_values": {
            "root_module": {
                "resources": [
                    {
                        "address": 'module.staging_apps.dokploy_compose.stack["canary"]',
                        "type": "dokploy_compose",
                        "name": "stack",
                        "values": {
                            "env": {},
                            "raw": {"compose_file": "path: /secret/data/infra3/production/db\n"},
                        },
                    }
                ]
            }
        },
        "resource_changes": [],
    }
    assert verify_stack_plan("stacks/30-apps/staging", stg_compose_bad).status == "FAIL"


def test_verify_10_base_plan_in_slim_formal_root(monkeypatch, tmp_path: Path) -> None:
    """Matches iac.yml $RUNNER_TEMP/formal_root (no services/ directory)."""
    from formal.model import plan_verify

    slim_root = tmp_path / "formal_root"
    slim_root.mkdir()
    for name in ("facts.yaml", "names.json"):
        shutil.copy2(REPO_ROOT / name, slim_root / name)
    for dname in ("formal", "lib"):
        shutil.copytree(REPO_ROOT / dname, slim_root / dname)
    monkeypatch.setattr(plan_verify, "REPO_ROOT", slim_root)

    base_ok = {
        "planned_values": {
            "root_module": {
                "resources": [
                    {
                        "address": 'cloudflare_dns_record.tunnel_cnames["dokploy_ui"]',
                        "type": "cloudflare_dns_record",
                        "name": "tunnel_cnames",
                        "values": {"name": "dokploy.zitian.party"},
                    },
                    {
                        "address": "cloudflare_d1_database.watchdog",
                        "type": "cloudflare_d1_database",
                        "name": "watchdog",
                        "values": {"name": "infra3-watchdog"},
                    },
                    {
                        "address": "cloudflare_workers_script.watchdog[0]",
                        "type": "cloudflare_workers_script",
                        "name": "watchdog",
                        "values": {
                            "script_name": "infra3-watchdog",
                            "bindings": [
                                {"type": "d1", "name": "WATCHDOG_DB", "id": "d1"},
                                {
                                    "type": "plain_text",
                                    "name": "WATCHDOG_HEARTBEATS_JSON",
                                    "text": (
                                        '[{"environment":"production",'
                                        '"name":"platform-alerting-probes",'
                                        '"intervalSeconds":60,"missMultiplier":3,'
                                        '"maxAgeSeconds":180}]'
                                    ),
                                },
                            ],
                        },
                    },
                    {
                        "address": "cloudflare_workers_cron_trigger.watchdog[0]",
                        "type": "cloudflare_workers_cron_trigger",
                        "name": "watchdog",
                        "values": {"schedules": [{"cron": "*/5 * * * *"}]},
                    },
                ]
            }
        },
        "resource_changes": [],
    }
    res_ok = verify_stack_plan("stacks/10-base", base_ok)
    assert res_ok.status == "PASS", res_ok.errors
    assert res_ok.errors == []

    for bad_cron in ("*/30 * * * *", "0 0 * * *"):
        base_bad_cron = copy.deepcopy(base_ok)
        base_bad_cron["planned_values"]["root_module"]["resources"][-1]["values"]["schedules"] = [
            {"cron": bad_cron}
        ]
        res_bad = verify_stack_plan("stacks/10-base", base_bad_cron)
        assert res_bad.status == "FAIL", bad_cron
        assert any("R-022 [V-M2-09]:" in e for e in res_bad.errors)


@pytest.mark.proof
def test_ci_plan_gate_and_dependency_closure_breakages_fail_closed(tmp_path: Path) -> None:
    """Deliberate breakages in dep closure, iac_gate, and PR-head binding fail closed."""
    _copy_minimal_repo(tmp_path)
    facts, laws, ratchet = load_facts(FACTS_PATH), load_laws(), load_ratchet()
    iac = tmp_path / ".github" / "workflows" / "iac.yml"
    orig_iac = iac.read_text(encoding="utf-8")

    # 1. New .tf file reference outside prod_pr_plan trigger set fails R-017.
    ext_dir = tmp_path / "custom_dir"
    ext_dir.mkdir()
    (ext_dir / "foo.txt").write_text("x\n", encoding="utf-8")
    tf_10 = tmp_path / "stacks" / "10-base" / "extra.tf"
    tf_10.write_text('locals { x = file("${path.module}/../../custom_dir/foo.txt") }\n', "utf-8")
    vr_dep = verify_repo(facts, laws, ratchet, root=tmp_path)
    assert any(
        e.startswith("R-017 [V-M1-01]:")
        and "prod_pr_plan regex misses dependency 'custom_dir/foo.txt'" in e
        and "pr_plan_gate_blocks_broken_plan" in e
        for e in vr_dep.hard_errors
    )
    tf_10.unlink()

    # 2. Disjoint-law breakages: weakening iac_gate (R-017) and dropping
    # REQUIRE_PR_CHANGESET_MATCH from a production stack (R-018).
    iac.write_text(
        orig_iac.replace('PLAN_RESULT" != "success"', 'PLAN_RESULT" = "never"').replace(
            'REQUIRE_PR_CHANGESET_MATCH="1"', "", 1
        ),
        "utf-8",
    )
    vr_gate_cs = verify_repo(facts, laws, ratchet, root=tmp_path)
    assert any(
        e.startswith("R-017 [V-M1-01]:")
        and "iac_gate missing fail-closed checks" in e
        and "pr_plan_gate_blocks_broken_plan" in e
        for e in vr_gate_cs.hard_errors
    )
    assert any(
        e.startswith("R-018 [V-M1-01]:")
        and "missing PR changeset check" in e
        and "prod_train_tag_dual_approval" in e
        for e in vr_gate_cs.hard_errors
    )

    # 3. Re-adding pull_request.paths filter fails R-017.
    iac.write_text(
        orig_iac.replace("  pull_request:\n", '  pull_request:\n    paths: ["stacks/**"]\n', 1),
        "utf-8",
    )
    vr_paths = verify_repo(facts, laws, ratchet, root=tmp_path)
    assert any(
        e.startswith("R-017 [V-M1-01]:")
        and "on.pull_request must not use paths filter" in e
        and "pr_plan_gate_blocks_broken_plan" in e
        for e in vr_paths.hard_errors
    )


def test_live_probe_helpers_require_owner_review_and_both_checks() -> None:
    """Single-Approval Merge-to-Apply and {ci, iac_gate}, as the live probe reads them."""
    from scripts.probe_live_facts import (
        main_grants_admin_bypass,
        main_requires_checks,
        production_locked_to_owner_on_main,
    )

    rs = [
        {
            "enforcement": "active",
            "conditions": {"ref_name": {"include": ["~DEFAULT_BRANCH"], "exclude": []}},
            "rules": [
                {"type": "pull_request", "parameters": {"require_code_owner_review": True}},
                {
                    "type": "required_status_checks",
                    "parameters": {"required_status_checks": [{"context": "ci"}]},
                },
            ],
        }
    ]
    pol = {"branch_policies": [{"type": "branch", "name": "main"}]}
    assert production_locked_to_owner_on_main({}, pol, rs) is True
    assert main_requires_checks(rs) is False
    rs[0]["rules"][1]["parameters"]["required_status_checks"].append({"context": "iac_gate"})
    assert main_requires_checks(rs) is True
    assert main_grants_admin_bypass(rs) is False
    rs[0]["bypass_actors"] = [
        {"actor_type": "User", "actor_id": 9999999, "bypass_mode": "always"}
    ]
    assert main_grants_admin_bypass(rs) is False
    rs[0]["bypass_actors"] = [
        {"actor_type": "User", "actor_id": 8103666, "bypass_mode": "exempt"}
    ]
    assert main_grants_admin_bypass(rs) is False
    rs[0]["bypass_actors"] = [
        {"actor_type": "User", "actor_id": 8103666, "bypass_mode": "always"}
    ]
    assert main_grants_admin_bypass(rs) is True
    rs[0]["bypass_actors"] = [
        {"actor_type": "RepositoryRole", "actor_id": 5, "bypass_mode": "always"}
    ]
    assert main_grants_admin_bypass(rs) is True


def _check_tf_block(res_type: str, values: dict, block: dict) -> None:
    attrs = block.get("attributes") or {}
    btypes = block.get("block_types") or {}
    for key, val in values.items():
        if key in attrs:
            spec = attrs[key]
            if val is None:
                continue
            nt = spec.get("nested_type")
            if nt:
                mode = nt.get("nesting_mode")
                if mode == "single":
                    assert isinstance(val, dict), f"{res_type}.{key} expected dict"
                    _check_tf_block(f"{res_type}.{key}", val, nt)
                elif mode in {"list", "set"}:
                    assert isinstance(val, list), f"{res_type}.{key} expected list"
                    for item in val:
                        assert isinstance(item, dict), f"{res_type}.{key}[] expected dict"
                        _check_tf_block(f"{res_type}.{key}[]", item, nt)
                continue
            t = spec.get("type")
            if t == "string":
                assert isinstance(val, str), f"{res_type}.{key} expected str"
            elif t == "bool":
                assert isinstance(val, bool), f"{res_type}.{key} expected bool"
            elif t == "number":
                assert isinstance(val, (int, float)) and not isinstance(val, bool)
            elif isinstance(t, list) and t[0] == "map":
                assert isinstance(val, dict), f"{res_type}.{key} expected map/dict"
            elif isinstance(t, list) and t[0] in {"list", "set"}:
                assert isinstance(val, list), f"{res_type}.{key} expected list"
        elif key in btypes:
            bt = btypes[key]
            mode = bt.get("nesting_mode")
            if val is None:
                continue
            if mode == "single":
                assert isinstance(val, dict), f"{res_type}.{key} expected single dict block"
                _check_tf_block(f"{res_type}.{key}", val, bt.get("block") or {})
            elif mode in {"list", "set"}:
                assert isinstance(val, list), f"{res_type}.{key} expected list block"
                for item in val:
                    assert isinstance(item, dict), f"{res_type}.{key}[] expected dict"
                    _check_tf_block(f"{res_type}.{key}[]", item, bt.get("block") or {})
        else:
            raise AssertionError(f"{res_type}: unknown provider attribute/block {key!r}")


def _load_provider_schemas(tmp_path: Path) -> dict[str, dict]:
    import json
    import os
    import subprocess

    sdir = tmp_path / "schema_probe"
    sdir.mkdir(exist_ok=True)
    cache = tmp_path / "plugin_cache"
    cache.mkdir(exist_ok=True)
    (sdir / "versions.tf").write_text(
        "terraform {\n  required_providers {\n"
        '    dokploy = { source = "registry.terraform.io/dokploy/dokploy",'
        ' version = ">= 0.1.0, < 0.2.0" }\n'
        '    proxmox = { source = "bpg/proxmox", version = "~> 0.127.0" }\n'
        '    cloudflare = { source = "cloudflare/cloudflare", version = "~> 5.30.0" }\n'
        "  }\n}\n",
        encoding="utf-8",
    )
    env = {**os.environ, "TF_PLUGIN_CACHE_DIR": str(cache)}
    subprocess.run(
        ["tofu", f"-chdir={sdir}", "init", "-backend=false", "-input=false", "-no-color"],
        env=env,
        check=True,
        stdout=subprocess.DEVNULL,
    )
    out = subprocess.run(
        ["tofu", f"-chdir={sdir}", "providers", "schema", "-json"],
        env=env,
        check=True,
        capture_output=True,
        text=True,
    ).stdout
    rschemas: dict[str, dict] = {}
    for pval in json.loads(out)["provider_schemas"].values():
        rschemas.update(pval.get("resource_schemas") or {})
    return rschemas


def test_plan_fixtures_match_real_tofu_provider_schemas_and_plan_output(tmp_path: Path) -> None:
    import http.server
    import json
    import os
    import shutil
    import subprocess
    import threading

    import pytest

    if shutil.which("tofu") is None:
        pytest.skip("tofu CLI not installed")
    rschemas = _load_provider_schemas(tmp_path)
    # Old broken mock (string env + compose_file_content) must be rejected by real schema oracle.
    with pytest.raises(AssertionError, match="expected map/dict"):
        _check_tf_block(
            "dokploy_compose",
            {"env": "SIGNOZ_JWT_SECRET=plaintext\n"},
            rschemas["dokploy_compose"]["block"],
        )
    with pytest.raises(AssertionError, match="unknown provider attribute/block"):
        _check_tf_block(
            "dokploy_compose",
            {"compose_file_content": "services: {}"},
            rschemas["dokploy_compose"]["block"],
        )

    class _StubDokploy(http.server.BaseHTTPRequestHandler):
        def log_message(self, *_args: object) -> None:
            pass

        def do_GET(self) -> None:
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            if "isCloud" in self.path:
                self.wfile.write(b"false")
            elif "organization" in self.path:
                self.wfile.write(b'{"id":"org_1","name":"test"}')
            else:
                self.wfile.write(b'"0.32.0"')

    srv = http.server.HTTPServer(("127.0.0.1", 0), _StubDokploy)
    port = srv.server_address[1]
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        pdir = tmp_path / "real_plan"
        pdir.mkdir()
        (pdir / "main.tf").write_text(
            "terraform {\n  required_providers {\n"
            '    dokploy = { source = "registry.terraform.io/dokploy/dokploy",'
            ' version = ">= 0.1.0, < 0.2.0" }\n'
            '  }\n}\nprovider "dokploy" {}\n'
            'resource "dokploy_project" "p" { name = "t" }\n'
            'resource "dokploy_compose" "ok" {\n'
            '  name = "otlp-production"\n'
            "  environment_id = dokploy_project.p.default_environment_id\n"
            '  compose_type = "docker-compose"\n'
            '  env = { PUBLIC_DOMAIN = "signoz.zitian.party" }\n'
            '  raw { compose_file = "services:\\n  app:\\n    image: alpine:3.20\\n" }\n}\n'
            'resource "dokploy_compose" "bad_plat" {\n'
            '  name = "otlp-bad"\n  environment_id = dokploy_project.p.default_environment_id\n'
            '  compose_type = "docker-compose"\n  env = { SIGNOZ_JWT_SECRET = "leak" }\n'
            '  raw { compose_file = "services:\\n  app:\\n    image: alpine:3.20\\n" }\n}\n'
            'resource "dokploy_compose" "bad_stg" {\n'
            '  name = "canary-bad"\n  environment_id = dokploy_project.p.default_environment_id\n'
            '  compose_type = "docker-compose"\n  env = {}\n'
            '  raw { compose_file = "path: /secret/data/infra3/production/db\\n" }\n}\n',
            encoding="utf-8",
        )
        env = {
            **os.environ,
            "TF_PLUGIN_CACHE_DIR": str(tmp_path / "plugin_cache"),
            "DOKPLOY_URL": f"http://127.0.0.1:{port}/api",
            "DOKPLOY_API_KEY": "dummy-test-key",
        }
        base_cmd = ["tofu", f"-chdir={pdir}"]
        for args in (
            ["init", "-backend=false", "-input=false", "-no-color"],
            ["plan", "-refresh=false", "-out=tfplan", "-input=false", "-no-color"],
        ):
            subprocess.run(base_cmd + args, env=env, check=True, stdout=subprocess.DEVNULL)
        plan = json.loads(
            subprocess.run(
                base_cmd + ["show", "-json", "tfplan"],
                env=env,
                check=True,
                capture_output=True,
                text=True,
            ).stdout
        )
    finally:
        srv.shutdown()

    by_name = {
        r["name"]: r
        for r in plan["planned_values"]["root_module"]["resources"]
        if r["type"] == "dokploy_compose"
    }
    for res in by_name.values():
        _check_tf_block("dokploy_compose", res["values"], rschemas["dokploy_compose"]["block"])

    def _wrap(res: dict) -> dict:
        mod_res = {**res, "address": f"module.platform.{res['address']}"}
        return {"planned_values": {"root_module": {"resources": [mod_res]}}, "resource_changes": []}

    assert verify_stack_plan("stacks/20-platform", _wrap(by_name["ok"])).status == "PASS"
    assert verify_stack_plan("stacks/20-platform", _wrap(by_name["bad_plat"])).status == "FAIL"
    stg_wrap = _wrap(by_name["bad_stg"])
    assert verify_stack_plan("stacks/30-apps/staging", stg_wrap).status == "FAIL"

    # Real repo compose files using OpenBao tmpfs shell expansion ($${VAR:?...}) must PASS.
    for svc in ("otlp", "analytics"):
        real_cf = (REPO_ROOT / "services" / svc / "compose.yaml").read_text(encoding="utf-8")
        real_plan = _wrap(
            {
                **by_name["ok"],
                "address": f'dokploy_compose.stack["{svc}"]',
                "values": {
                    "env": {"PUBLIC_DOMAIN": f"{svc}.zitian.party"},
                    "raw": {"compose_file": real_cf},
                },
            }
        )
        assert verify_stack_plan("stacks/20-platform", real_plan).status == "PASS", svc

    # Compose YAML environment block leaking legacy secret fails; missing raw emits error once.
    leak_cf = "services:\n  a:\n    environment:\n      SIGNOZ_JWT_SECRET: x\n"
    leak_yaml = _wrap(
        {**by_name["ok"], "values": {"env": {}, "raw": {"compose_file": leak_cf}}}
    )
    assert verify_stack_plan("stacks/20-platform", leak_yaml).status == "FAIL"
    no_raw_res = verify_stack_plan(
        "stacks/20-platform", _wrap({**by_name["ok"], "values": {"env": {}}})
    )
    assert no_raw_res.status == "FAIL"
    assert sum("missing_or_invalid_raw_block" in e for e in no_raw_res.errors) == 1
    bad_yaml = _wrap(
        {**by_name["ok"], "values": {"env": {}, "raw": {"compose_file": "services: [unclosed"}}}
    )
    assert verify_stack_plan("stacks/20-platform", bad_yaml).status == "FAIL"
    alt_src = _wrap(
        {**by_name["ok"], "values": {"env": {}, "git": {"url": "https://example.com/r.git"}}}
    )
    assert verify_stack_plan("stacks/20-platform", alt_src).status == "FAIL"
    unk_env_plan = {
        "planned_values": {"root_module": {"resources": []}},
        "resource_changes": [
            {
                "address": 'module.platform.dokploy_compose.stack["otlp"]',
                "type": "dokploy_compose",
                "name": "stack",
                "change": {
                    "actions": ["create"],
                    "after": {"raw": {"compose_file": "services: {}"}},
                    "after_unknown": {"env": True},
                },
            }
        ],
    }
    assert verify_stack_plan("stacks/20-platform", unk_env_plan).status == "FAIL"

    # Schema-validated 00-foundation plan + Access/firewall/VM/disposable mutations.
    data00_mib = load_facts(FACTS_PATH)["machines"]["data00"]["ram_gb"] * 1024
    vm_data = {
        "address": 'proxmox_virtual_environment_vm.persistent["data00"]',
        "type": "proxmox_virtual_environment_vm", "name": "persistent", "index": "data00",
        "values": {
            "name": "data00", "on_boot": True, "protection": True,
            "cpu": [{"cores": 8}], "memory": [{"dedicated": data00_mib, "floating": 0}],
            "disk": [{"discard": "on"}],
        },
    }
    fw_data = {
        "address": 'proxmox_virtual_environment_firewall_options.persistent["data00"]',
        "type": "proxmox_virtual_environment_firewall_options",
        "name": "persistent", "index": "data00",
        "values": {
            "vm_id": 1003, "enabled": True, "macfilter": True, "ipfilter": True,
            "ndp": False, "radv": False, "input_policy": "DROP", "output_policy": "DROP",
        },
    }
    acc_ok = {
        "address": 'cloudflare_zero_trust_access_application.apps["bao"]',
        "type": "cloudflare_zero_trust_access_application", "name": "apps", "index": "bao",
        "values": {
            "name": "bao", "domain": "bao.zitian.party",
            "policies": [
                {"decision": "allow", "include": [{"email": {"email": "@".join(("u", "ex.test"))}}]}
            ],
        },
    }
    for r in (vm_data, fw_data, acc_ok):
        _check_tf_block(r["type"], r["values"], rschemas[r["type"]]["block"])
    fnd_ok = {
        "planned_values": {"root_module": {"resources": [vm_data, fw_data, acc_ok]}},
        "resource_changes": [],
    }
    assert verify_stack_plan("stacks/00-foundation", fnd_ok).status == "PASS"
    vnc = "https://a.example/^/api2/json/nodes/[^/]+/(qemu|lxc)/[0-9]+/vncwebsocket$"
    for idx, patch in (
        (2, {"policies": [{"decision": "allow", "include": [{"everyone": {}}]}]}),
        (2, {"policies": []}),
        (2, {"policies": "not-a-list"}),
        (
            2,
            {
                "destinations": [{"type": "public", "uri": vnc}, {"type": "public", "uri": "b"}],
                "policies": [{"decision": "bypass", "include": [{"everyone": {}}]}],
            },
        ),
        (
            2,
            {
                "destinations": [{"type": "public", "uri": vnc}, {"type": "private", "cidr": "x"}],
                "policies": [{"decision": "bypass", "include": [{"everyone": {}}]}],
            },
        ),
        (
            2,
            {
                "destinations": [{"type": "public", "uri": f"{vnc}/../admin"}],
                "policies": [{"decision": "bypass", "include": [{"everyone": {}}]}],
            },
        ),
        (1, {"vm_id": None}),
        (1, {"ipfilter": False}),
        (0, {"memory": [{"dedicated": data00_mib, "floating": 2048}]}),
        (0, {"memory": []}),
        (0, {"cpu": []}),
    ):
        mut = copy.deepcopy(fnd_ok)
        mut["planned_values"]["root_module"]["resources"][idx]["values"].update(patch)
        assert verify_stack_plan("stacks/00-foundation", mut).status == "FAIL", patch

    # Non-disposable firewall resource keyed "gateway00" must NOT get the gateway exemption.
    spoof_gw_fw = copy.deepcopy(fnd_ok)
    spoof_gw_fw["planned_values"]["root_module"]["resources"][1].update(
        {
            "address": 'proxmox_virtual_environment_firewall_options.evil["gateway00"]',
            "name": "evil",
            "index": "gateway00",
        }
    )
    spoof_gw_fw["planned_values"]["root_module"]["resources"][1]["values"]["ipfilter"] = False
    assert verify_stack_plan("stacks/00-foundation", spoof_gw_fw).status == "FAIL"

    # Static HCL falsification on a copied stacks/00-foundation tree.
    from formal.model.extractors.infra_hcl import (
        extract_access_facts,
        extract_foundation_facts,
        validate_access_policies,
    )

    # Non-literal concat operand must fail closed when allow_hcl_expr=True.
    assert validate_access_policies(
        "t",
        is_standalone_policy=False,
        app_targets=[],
        raw_policies='concat([{ decision = "allow", include = [{ email = {} }] }], var.extra)',
        allow_hcl_expr=True,
    )

    f_copy = tmp_path / "stacks" / "00-foundation"
    shutil.copytree(REPO_ROOT / "stacks" / "00-foundation", f_copy)
    assert extract_access_facts(tmp_path)[1] == []
    cf = f_copy / "cloudflare.tf"
    cf_orig = cf.read_text(encoding="utf-8")
    owner_blk = "email = {\n              email = var.owner_email\n            }"
    cf.write_text(cf_orig.replace(owner_blk, "everyone = {}"), encoding="utf-8")
    assert extract_access_facts(tmp_path)[1], "everyone = {} must fail static Access check"
    cf.write_text(cf_orig, encoding="utf-8")

    mtf = f_copy / "vms.tf"
    mtf_orig = mtf.read_text(encoding="utf-8")
    assert not extract_foundation_facts(tmp_path)["bad_locks"]
    mtf.write_text(
        mtf_orig.replace("for_each = local.disposable_vms", "for_each = local.vm_specs", 1),
        encoding="utf-8",
    )
    assert any(
        "for_each_not_disposable_vms" in e for e in extract_foundation_facts(tmp_path)["bad_locks"]
    )
    mtf.write_text(mtf_orig, encoding="utf-8")

    fwf = f_copy / "firewall.tf"
    fwf_orig = fwf.read_text(encoding="utf-8")
    assert not extract_foundation_facts(tmp_path)["bad_refs"]
    fw_vid = "vm_id         = proxmox_virtual_environment_vm.persistent[each.key].vm_id"
    fwf.write_text(fwf_orig.replace(fw_vid, "", 1), encoding="utf-8")
    assert any("node_level_firewall" in e for e in extract_foundation_facts(tmp_path)["bad_refs"])


def test_modules_facet_prose_drift_rejects_stale_ram_and_retired_terms() -> None:
    from formal.model.modules_ir import extract_facet_prose_drift

    facts = load_facts(FACTS_PATH)
    mods = load_modules()
    assert extract_facet_prose_drift(mods, facts) == []

    stale_ram = copy.deepcopy(mods)
    stale_ram["units"][0]["facets"]["compute"] = "Host Prod00 pinned 11 GiB RAM, balloon=false"
    ram_errs = extract_facet_prose_drift(stale_ram, facts)
    assert any("ram_drift:" in e and "prod00=11!=8" in e for e in ram_errs)

    multi_host_ok = copy.deepcopy(mods)
    multi_host_ok["units"][0]["facets"]["compute"] = "dokploy00 connects to prod00 8 GB RAM"
    assert extract_facet_prose_drift(multi_host_ok, facts) == []

    stale_span = copy.deepcopy(mods)
    stale_span["units"][0]["facets"]["compute"] = "ubuntu100 Elastic balloon 2..9 GB + 4 GB swap"
    span_errs = extract_facet_prose_drift(stale_span, facts)
    assert any("ram_drift:" in e and "ubuntu100=2..9!=1..9" in e for e in span_errs)

    retired = copy.deepcopy(mods)
    retired["units"][0]["facets"]["telemetry"] = "Disk watermark checks and storage halt guard"
    ret_errs = extract_facet_prose_drift(retired, facts)
    assert any("retired_term:" in e and "storage halt guard" in e for e in ret_errs)
