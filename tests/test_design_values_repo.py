"""Design values about the repository itself: workflows, stacks, compose files and CI.

Each test reads what production is built from and compares it with a value of
formal/model/values/, so no line of the proof graph keeps a verdict that the code has left.
Where a test counts what is not on a reviewed list, a new name counts until someone reviews it.
"""

from __future__ import annotations

import os
import re
import subprocess
from collections import defaultdict
from pathlib import Path
from types import SimpleNamespace

import yaml

from lib.repo_reading.ci_gates import check_plan_closure_and_gates, check_workflows_hygiene
from lib.repo_reading.compose import interpolations, leaves, passed_through
from lib.repo_reading.env_graph import build_env_graph
from lib.repo_reading.files import iter_repo_text_files, parse_codeowners
from lib.repo_reading.layers import (
    extract_compose_edges,
    extract_declared_and_flow_unit_edges,
    extract_stack_edges_and_encap,
    is_main_ref_conjunctive,
)
from lib.repo_reading.modules import compute_stratum_poset, load_modules
from lib.repo_reading.workflows import local_workflow
from lib.ssot import load_facts, load_yaml_text
from tests.test_design_values import ROOT, design_value

SECRET_REF = re.compile(r"\bsecrets(?:\.|\[\s*')([A-Za-z_]\w*)")
# Names that change nothing on their own: identifiers, addresses of a service and mail addresses.
NOT_A_KEY = {
    "AI_EMAIL",
    "CF_ACCESS_CLIENT_ID",
    "CI_PRODUCTION_SERVICE_TOKEN_ID",
    "CI_STAGING_SERVICE_TOKEN_ID",
    "CLOUDFLARE_ACCOUNT_ID",
    "CLOUDFLARE_ZONE_ID",
    "GATEWAY00_TUNNEL_ID",
    "OWNER_EMAIL",
    "PROD_CANARY_ROLE_ID",
    "PROD_PORTAL_ROLE_ID",
    "PROD_RUSTFS_ROLE_ID",
    "R2_ACCESS_KEY_ID",
    "R2_S3_ENDPOINT",
}
# Resource and data types that put no new secret into state.
NO_SECRET_IN_STATE = {
    "data.cloudflare_zero_trust_access_applications",
    "data.cloudflare_zone",
    "cloudflare_d1_database",
    "cloudflare_dns_record",
    "cloudflare_workers_cron_trigger",
    "cloudflare_workers_kv_namespace",
    "cloudflare_workers_script",
    "cloudflare_workers_script_subdomain",
    "cloudflare_zero_trust_access_application",
    "cloudflare_zero_trust_tunnel_cloudflared",
    "cloudflare_zero_trust_tunnel_cloudflared_config",
    "dokploy_compose",
    "dokploy_deployment",
    "dokploy_domain",
    "dokploy_project",
    "dokploy_server",
    "dokploy_ssh_key",
    "proxmox_virtual_environment_firewall_ipset",
    "proxmox_virtual_environment_firewall_options",
    "proxmox_virtual_environment_firewall_rules",
    "proxmox_virtual_environment_vm",
    "vault_approle_auth_backend_role",
    "vault_auth_backend",
    "vault_mount",
    "vault_policy",
}
# Settings of the plain-text environment that hold nothing secret.
PUBLIC_SETTINGS = {
    "APP_CONTAINER",
    "DATA_PATH",
    "DATA_ROOT",
    "ENVIRONMENT",
    "EXPECTED_PROD_APP_CONTAINERS",
    "FORWARDED_ALLOW_IPS",
    "GIT_COMMIT_SHA",
    "GITHUB_ACTIONS",
    "IMAGE_DIGEST",
    "INFRA_SERVICE_ID",
    "INGEST_DOMAIN",
    "INTERNAL_DOMAIN",
    "OPENPANEL_API_URL",
    "OPENPANEL_SCRIPT_URL",
    "OTEL_EXPORTER_OTLP_ENDPOINT",
    "OTEL_SERVICE_NAME",
    "PORT",
    "POSTGRES_CONTAINER",
    "PUBLIC_DOMAIN",
    "REDIS_CONTAINER",
    "RELEASE_ID",
    "S3_BUCKET",
    "S3_ENDPOINT",
    "S3_REGION",
    "SECRET_PATH",
    "SERVICE_VERSION",
    "VAULT_ADDR",
    "VAULT_AGENT_CONTAINER",
    "VAULT_ROLE_ID",
}
KEY_NAME = r"\w*(?:TOKEN|SECRET|PASSWORD|PASS|KEY)\w*"
STAND_INS = (
    rf"\$\$?\{{({KEY_NAME}):?[-=]\$\$?\{{?({KEY_NAME})",  # shell and compose
    rf"env\.({KEY_NAME})\s*(?:\|\||\?\?)\s*env\.({KEY_NAME})",  # JavaScript
    rf"secrets\.({KEY_NAME})\s*\|\|\s*secrets\.({KEY_NAME})",  # workflow expressions
    rf"coalesce\(\s*var\.({KEY_NAME})\s*,\s*var\.({KEY_NAME})",  # OpenTofu
)
CREDENTIAL = re.compile(
    r"(?:SECRET_ID|SECRET|TOKEN|PASSWORD|API_KEY|ACCESS_KEY|SECRET_KEY|PRIVATE_KEY|"
    r"ENCRYPTION_KEY)$"
)


def load_confirmed_laws() -> list[dict]:
    return load_yaml_text(_text(ROOT / "formal" / "intent" / "confirmed.yaml"))["laws"]


def _workflows() -> dict[str, dict]:
    files = sorted((ROOT / ".github" / "workflows").glob("*.y*ml"))
    return {p.name: load_yaml_text(p.read_text(encoding="utf-8")) for p in files}


def _triggers(workflow: dict) -> dict:
    on = workflow["on"] if "on" in workflow else workflow[True]
    return {on: None} if isinstance(on, str) else dict.fromkeys(on) if isinstance(on, list) else on


def _tracked(*under: str) -> list[Path]:
    shown = subprocess.run(
        ["git", "ls-files", "-z", *under], cwd=ROOT, capture_output=True, text=True, check=True
    ).stdout
    return [ROOT / name for name in shown.split("\0") if name]


def _text(path: Path) -> str:
    return path.read_text(encoding="utf-8", errors="replace")


def test_workflows_reference_the_bootstrap_secrets() -> None:
    files = [*(ROOT / ".github" / "workflows").glob("*.y*ml")]
    files += (ROOT / ".github" / "actions").rglob("action.y*ml")
    found: set[str] = set()
    for path in files:
        text = _text(path)
        assert not re.search(r"toJSON\(\s*secrets|secrets\[\s*[^'\s]", text), path.name
        found |= set(SECRET_REF.findall(text))
    for workflow in _workflows().values():
        for job in (workflow.get("jobs") or {}).values():
            if job.get("secrets") == "inherit":  # only a workflow of this repository may get all
                assert str(job.get("uses")).startswith("./")
    allowed = set(load_modules()["ci_secret_contract"]["bootstrap_allowlist"])
    outside = len(found - allowed)
    assert outside == design_value("workflow_secrets_outside_the_bootstrap_list")


def test_keys_of_the_jobs_that_run_before_a_merge() -> None:
    keys: set[str] = set()
    for workflow in _workflows().values():
        triggers = _triggers(workflow)
        unmerged = {"pull_request", "pull_request_target"} & set(triggers)
        if "push" in triggers and (triggers["push"] or {}).get("branches") != ["main"]:
            unmerged.add("push")
        if not unmerged:
            continue
        for job in (workflow.get("jobs") or {}).values():
            condition = str(job.get("if") or "")
            if "pull_request_target" not in unmerged and is_main_ref_conjunctive(condition):
                continue
            called = local_workflow(ROOT, job.get("uses"))
            refs = set(SECRET_REF.findall(yaml.dump([job, called])))
            keys |= refs - NOT_A_KEY
    assert len(keys) == design_value("keys_that_can_change_something_before_a_merge")


def test_code_that_writes_to_the_password_manager() -> None:
    # The words of a command may be separated as a shell line or as a list in a program.
    writes = re.compile(
        r"\bop\b[^\n]{0,60}?\b(?:item|document)[\s\"',]+(?:create|edit|delete|move)\b"
        r"|resource\s+\"onepassword_item\""
        r"|\bitems\.(?:create|put|delete|archive)\s*\("
    )
    skipped = ("tests", "docs")
    hits = [
        path
        for path in _tracked()
        if path.suffix != ".md"
        and path.relative_to(ROOT).parts[0] not in skipped
        and path.is_file()
        and writes.search(_text(path))
    ]
    assert len(hits) == design_value("code_that_writes_to_the_password_manager"), hits


def test_actions_are_pinned_to_a_full_commit() -> None:
    errors: list[str] = []
    all_pinned, _ = check_workflows_hygiene(ROOT, errors)
    unpinned = [e for e in errors if "unpinned" in e]
    assert all_pinned is (not unpinned), errors  # an unreadable file is not a pass
    assert len(unpinned) == design_value("actions_without_a_full_commit_pin"), unpinned


def test_locked_paths_belong_to_the_owner_alone() -> None:
    [law] = [law for law in load_confirmed_laws() if law["id"] == "R-017"]
    lines, twice = parse_codeowners(ROOT / ".github" / "CODEOWNERS")
    owner = ("@wangzitian0",)
    wrong = {path for path in law["required_codeowners"] if lines.get(path) != owner}
    # A later line wins in CODEOWNERS, so a line for anyone else can take a locked file back.
    wrong |= {path for path, owners in lines.items() if owners != owner} | set(twice)
    assert len(wrong) == design_value("locked_paths_not_owned_by_the_owner_alone"), wrong


def test_the_iac_gate_needs_a_green_production_plan() -> None:
    errors: list[str] = []
    closed, gated, _, _ = check_plan_closure_and_gates(ROOT, load_modules(), errors)
    job = _workflows()["iac.yml"]["jobs"]["iac_gate"]
    [judge] = job["steps"]

    def gate_passes(validate: str, needs_plan: str, plan: str) -> bool:
        env = {**os.environ, "VALIDATE_RESULT": validate, "PROD_PR_PLAN": needs_plan}
        env["PLAN_RESULT"] = plan
        return subprocess.run(["bash", "-c", judge["run"]], env=env, check=False).returncode == 0

    holds = (
        closed
        and gated
        and "plan_production_pr" in job["needs"]
        and str(job["if"]).startswith("always()")
        and not {"continue-on-error"} & set(job)
        and not {"if", "continue-on-error"} & set(judge)
        and gate_passes("success", "true", "success")
        and gate_passes("success", "false", "skipped")
        and not any(gate_passes("success", "true", r) for r in ("failure", "skipped", "cancelled"))
        and not gate_passes("failure", "false", "skipped")
    )
    assert holds is design_value("the_iac_gate_needs_a_green_production_plan"), errors


def test_the_public_scan_is_part_of_the_required_check() -> None:
    jobs = _workflows()["ci.yml"]["jobs"]
    scan_job, gate = jobs["fast"], jobs["ci"]
    scans = [
        step
        for step in scan_job["steps"]
        if re.search(
            r"^\s*\.venv/bin/python -I lib/hygiene\.py\s*$", step.get("run", ""), re.M
        )
        and step["run"].startswith("set -euo pipefail")
        and not {"if", "continue-on-error"} & set(step)
    ]
    [judge] = gate["steps"]

    def gate_passes(fast: str) -> bool:
        env = {**os.environ, "EVENT_NAME": "pull_request", "PROOF_RESULT": "success"}
        env["FAST_RESULT"] = fast
        return subprocess.run(["bash", "-c", judge["run"]], env=env, check=False).returncode == 0

    required = (
        bool(scans)
        and not {"if", "continue-on-error"} & set(scan_job)
        and "fast" in gate["needs"]
        and gate["if"] == "always()"
        and gate_passes("success")
        and not gate_passes("failure")
        and not gate_passes("skipped")
    )
    assert required is design_value("the_public_scan_is_part_of_the_required_check")


OWN_ISSUE_WRITERS = (".github/actions/iac/drift_report.sh", ".github/workflows/link-check.yml")


def test_plan_comments_carry_counts_and_names() -> None:
    iac = ROOT / ".github" / "actions" / "iac"
    config = yaml.safe_load(_text(iac / "tfcmt.yaml"))
    texts = list(config["templates"].values())
    overridden = {"plan": ("when_plan_error", "when_parse_error"), "apply": ("when_parse_error",)}
    for command, cases in overridden.items():
        # tfcmt's own template of a case that is not overridden prints the whole output.
        own = config["terraform"][command]
        texts += [own["template"], *(own[case]["template"] for case in cases)]
    printed = {name for text in texts for name in re.findall(r"(?<![\w$])\.([A-Z]\w*)", text)}
    allowed = {"Vars", "ExitCode", "Result", "HasDestroy"}
    allowed |= {f"{kind}Resources" for kind in ("Created", "Updated", "Replaced", "Deleted")}
    passed_in = set(re.findall(r'-var "(\w+):', _text(iac / "run_iac_stack.sh")))
    names = {"target", "destroy_targets", "changeset_sha256"}
    names |= {"pr_head_sha", "bind_sha"}
    # A call of `gh api` writes when it sends a field, a body or a writing method.
    flags = r"-f|-F|--field|--raw-field|--input|(?:-X|--method)[ =]?(?:POST|PATCH|PUT)"
    writes = re.compile(rf"(?:^|\s)(?:{flags})(?:\s|=)")
    others = []
    for path in _tracked(".github"):
        text = _text(path).replace("\\\n", " ")
        posted = [
            line
            for line in text.splitlines()
            if re.search(r"\bgh api\b.*comments|api\.github\.com.*comments", line)
            and (writes.search(line) or re.search(r"\bcurl\b.*(?:-d|--data\S*|-X ?POST)", line))
        ]
        if posted or re.search(r"gh (?:pr|issue) comment|createComment|addComment", text):
            others.append(path)
    # These two write on their own issue, with stack names, exit codes and link results.
    others = [path for path in others if path not in {ROOT / name for name in OWN_ISSUE_WRITERS}]
    safe = printed <= allowed and passed_in <= names and not others
    assert safe is design_value("plan_comments_carry_counts_and_names_only"), (printed, passed_in)


def test_every_machine_has_converge_code() -> None:
    machines = load_facts()["machines"]
    bare = []
    for machine in machines:
        playbook = ROOT / "hosts" / machine / "playbook.yml"
        plays = load_yaml_text(_text(playbook)) if playbook.is_file() else []
        if not any(play.get("tasks") or play.get("roles") for play in plays or []):
            bare.append(machine)
    assert len(bare) == design_value("machines_without_converge_code"), bare


def test_stack_declarations_that_put_a_secret_into_state() -> None:
    declared: list[str] = []
    for path in _tracked("stacks", "modules"):
        if path.suffix != ".tf":
            continue
        for block, kind in re.findall(r'^\s*(resource|data)\s+"(\w+)"', _text(path), re.M):
            declared.append(kind if block == "resource" else f"data.{kind}")
    assert declared, "no declaration was read"
    holding = [kind for kind in declared if kind not in NO_SECRET_IN_STATE]
    assert len(holding) == design_value("stack_declarations_that_put_a_new_secret_into_state")


def test_credentials_given_to_containers_through_the_environment() -> None:
    given: list[tuple[str, str]] = []
    for path in sorted((ROOT / "services").glob("*/compose.yaml")):
        for name, service in (load_yaml_text(_text(path)).get("services") or {}).items():
            settings = service.get("environment") or {}
            if isinstance(settings, list):
                settings = dict(entry.partition("=")[::2] for entry in settings)
            for key, value in settings.items():
                if not CREDENTIAL.search(key):
                    continue
                given.append((path.parent.name, name))
    assert len(given) == design_value("secrets_given_to_a_container_through_its_environment")


def _compose_files() -> dict[str, str]:
    files = sorted((ROOT / "services").glob("*/compose*.y*ml"))
    assert files, "no compose file was read"
    return {p.parent.name: _text(p) for p in files}


def test_compose_reads_of_a_key_stop_when_it_is_missing() -> None:
    passed_on: set[tuple[str, str]] = set()
    for service, text in _compose_files().items():
        doc = load_yaml_text(text)
        # `${KEY}`, `$KEY`, `${KEY:-}` and a bare `KEY:` all go on with an empty value.
        reads = [(name, op) for leaf in leaves(doc) for name, op, _ in interpolations(leaf)]
        reads += [(name, "") for name in passed_through(doc)]
        passed_on |= {
            (service, name)
            for name, op in reads
            if CREDENTIAL.search(name) and op not in ("?", ":?")
        }
    assert len(passed_on) == design_value("keys_passed_on_empty_when_missing"), passed_on


def test_settings_of_the_deployment_platform() -> None:
    graph = build_env_graph(ROOT)
    assert not graph.errors, graph.errors
    plain = {name for (name,) in graph.edges["env_plain"]}
    marked = {name for (name,) in graph.edges["env_sens"]}
    assert plain and graph.edges["env_req"], "nothing was read"
    sensitive = (plain - PUBLIC_SETTINGS) | (plain & marked)
    assert len(sensitive) == design_value("sensitive_names_the_code_puts_in_plain_settings")
    # B3 is a stack variable and B5 a compose file: the code supplies both. B1, the repository
    # secrets, rests on a dated reading and is left to the line about values being there.
    required = {(b, v) for b, v in graph.edges["env_req"] if b.startswith(("B3.", "B5."))}
    assert {b.split(".")[0] for b, _ in required} == {"B3", "B5"}, "a kind of setting was not read"
    unsupplied = required - set(graph.edges["env_prod"])
    assert len(unsupplied) == design_value("required_settings_without_a_supplier"), unsupplied


def test_keys_that_stand_in_for_another() -> None:
    found: set[tuple[str, str, str]] = set()
    for path in _tracked("services", "stacks", "modules", "scripts", "hosts", ".github"):
        text = _text(path)
        for pattern in STAND_INS:
            for key, other in re.findall(pattern, text):
                if key != other:
                    found.add((path.relative_to(ROOT).as_posix(), key, other))
    for service, text in _compose_files().items():
        # A value written into the file stands in for the key just as another key does.
        for key, _ in re.findall(r"(?<!\$)\$\{(\w+):?-([^}$]+)\}", text):
            if CREDENTIAL.search(key):
                found.add((f"services/{service}", key, "a written value"))
    assert len(found) == design_value("keys_with_another_key_standing_in"), sorted(found)


def test_no_layer_needs_one_above_it() -> None:
    facts, modules = load_facts(), load_modules()
    ir = SimpleNamespace(unit_edges_by_kind=defaultdict(dict))
    # An app on the external VPS counts against its layer until the law R-028 is confirmed.
    laws = load_confirmed_laws()
    confirmed = any(law["id"] == "R-028" and law.get("status") == "Confirmed" for law in laws)
    extract_declared_and_flow_unit_edges(ir, facts, modules)
    extract_stack_edges_and_encap(ir, ROOT, facts, r028_confirmed=confirmed)
    extract_compose_edges(ir, ROOT, facts, r028_confirmed=confirmed)
    below = compute_stratum_poset(modules)
    edges = [
        edge
        for kind in ("unit_run_dep", "unit_converge_dep")
        for edge in ir.unit_edges_by_kind[kind]
    ]
    assert edges, "no dependency was read"
    upward = [(a, b) for a, b in edges if b not in below.get(a, {a})]
    assert len(upward) == design_value("dependencies_on_a_layer_above"), upward


def test_the_portal_address_asks_for_sign_in() -> None:
    stack = ROOT / "stacks" / "10-base"
    locals_tf, cloudflare_tf = _text(stack / "locals.tf"), _text(stack / "cloudflare.tf")
    # The portal is `human` in the inventory, every published route that is not public gets an
    # Access application, and staging is `human` whatever the inventory says.
    by_environment = 'inst.env == "staging" ? "human" : '
    by_environment += 'lookup(local.facts.apps[inst.app], "access", "human")'
    opening = 'resource "cloudflare_zero_trust_access_application" "browser_endpoints" {'
    application = cloudflare_tf.partition(opening)[2].partition("\nresource ")[0]
    asks = (
        load_facts()["apps"]["portal"]["access"] == "human"
        and by_environment in locals_tf
        and 'k => r if r.access != "public"' in locals_tf
        and "for_each = local.browser_access_apps" in application
        # A person signs in by email, a probe or a pipeline by its token, and nobody else passes.
        and set(re.findall(r'decision\s*=\s*"(\w+)"', application)) == {"allow", "non_identity"}
        and set(re.findall(r"^\s*(\w+) = \{$", application, re.M)) == {"email", "service_token"}
    )
    assert asks is design_value("portal_public_address_asks_for_sign_in")


def test_nothing_names_the_retired_login_system() -> None:
    files = iter_repo_text_files(
        ROOT,
        ("services", "modules", "stacks", "hosts", "scripts"),
        suffixes=frozenset({".yml", ".yaml", ".tf", ".py", ".sh"}),
        extra_files=("facts.yaml",),
    )
    hits = [rel for rel, text in files if "authentik" in text.lower()]
    hits += [p for p in _tracked(".github", "lib") if "authentik" in _text(p).lower()]
    assert len(hits) == design_value("places_that_name_the_retired_login_system"), hits
