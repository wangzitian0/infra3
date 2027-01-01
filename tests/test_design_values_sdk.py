"""What infra2-sdk asks of the platform and what design 3.4 builds on, as the code has it today.

Each row measures the code and compares it with the value in `formal/model`. A regression fails, and
so does a change that builds the thing, until the value and its note are updated with it.
"""

from __future__ import annotations

import ast
import json
import re
import shutil
from pathlib import Path
from typing import Any

import hcl2
import pytest
import yaml

from formal.model import grounding
from lib.compose import resolve_app_settings
from tests.design_fakes import ROOT, outside_watchdog
from tests.test_design_values import design_value
from tests.test_r011_home_lan_isolation import (
    _iter_ansible_tasks,
    _strip_nft_comments,
    check_gateway_forward_home_lan_drop,
)

DEMO = yaml.safe_load((ROOT / "services/canary/compose.yaml").read_text("utf-8"))["services"]
NAMES = json.loads((ROOT / "names.json").read_text("utf-8"))
SETTINGS = resolve_app_settings("canary", "production", NAMES, {"prefect": True})
GATEWAY = ROOT / "hosts/gateway00/playbook.yml"


def words(path: str) -> set[str]:
    """The text constants and names of a Python file, its comments and docstrings left out."""
    tree = ast.parse((ROOT / path).read_text("utf-8"))
    docs = {
        id(n.body[0].value)
        for n in ast.walk(tree)
        if isinstance(n, ast.Module | ast.FunctionDef | ast.ClassDef)
        and n.body
        and isinstance(n.body[0], ast.Expr)
    }
    texts = {n.value for n in ast.walk(tree) if isinstance(n, ast.Constant) and id(n) not in docs}
    return {t for t in texts if isinstance(t, str)}


def stack_settings() -> dict[str, str]:
    """What the parsed stack module hands to an application, each name with its expression."""
    text = json.dumps(hcl2.loads((ROOT / "modules/stack/apps.tf").read_text("utf-8")))
    inner = text[text.index("sdk_env = app") :]
    return dict(re.findall(r"\b([A-Z][A-Z0-9_]+) = (.+?)(?=, [A-Z][A-Z0-9_]+ = |\})", inner))


STACK = stack_settings()
START = " ".join(DEMO["app"]["command"])
LABELS = " ".join(DEMO["app"]["labels"])


def constant(path: str, name: str) -> Any:
    """What a top-level name of a Python file is set to."""
    body = ast.parse((ROOT / path).read_text("utf-8")).body
    found = [n for n in body if isinstance(n, ast.Assign)]
    [value] = [n.value for n in found if [ast.unparse(x) for x in n.targets] == [name]]
    return ast.literal_eval(value)


MADE = {url for _, url, _ in constant("stacks/15-secrets/provision.py", "STORES").values()}
BY_HAND = set(constant("stacks/15-secrets/provision.py", "OBJECT_STORE"))


def handed(name: str) -> bool:
    """A setting gets to the application through its one way: the container's own plain settings,
    with a value of their own or one from the stack, or the secret store. Of the store, the stack
    names what the code makes, and the provisioning reports a missing key that a person makes."""
    if name not in (plain := DEMO["app"]["environment"]):
        return name in BY_HAND or (name in MADE and STACK.get(name) == "null")
    read = re.fullmatch(r"\$\{(\w+)(?::([-?])(.*))?\}", str(plain[name]))
    if read is None or (read[2] == "-" and read[3]):
        return True
    return STACK.get(read[1], "null") != "null"


def given(*names: str) -> bool:
    return all(handed(name) for name in names)


def nftables() -> str:
    play = yaml.safe_load(GATEWAY.read_text("utf-8"))
    tasks = [t.get("ansible.builtin.copy") for t in _iter_ansible_tasks(play)]
    [rules] = [t["content"] for t in tasks if t and t.get("dest") == "/etc/nftables.conf"]
    return _strip_nft_comments(rules)


def seconds(compose: dict[str, Any]) -> int:
    return int(str(compose.get("stop_grace_period", "10s")).removesuffix("s"))


def secret_inputs() -> int:
    """The variables of the stacks that are marked as secret."""
    files = [p for p in (ROOT / "stacks").rglob("variables.tf") if ".terraform" not in p.parts]
    found = [v for p in files for v in hcl2.loads(p.read_text("utf-8")).get("variable", [])]
    return sum(bool(spec.get("sensitive")) for v in found for spec in v.values())


def owners_of(path: str) -> set[str]:
    rows = [r.split() for r in (ROOT / ".github/CODEOWNERS").read_text("utf-8").splitlines()]
    return {who for row in rows if row and row[0] == path for who in row[1:]}


def test_the_watchdog_reads_the_body_of_the_health_page() -> None:
    """A page that answers 200 and says in its body that a store is broken, seen twice."""
    told = outside_watchdog("""
fresh({ WATCHDOG_TARGETS_JSON: JSON.stringify([{ name: "app", environment: "production",
  severity: "P0", url: "https://app.invalid/health", statuses: [200], gated: false }]) });
const plain = globalThis.fetch;
globalThis.fetch = async (url, init) => String(url) === "https://app.invalid/health"
  ? new Response('{"status":"degraded","components":{"database":"down"}}') : plain(url, init);
for (let turn = 0; turn < 3; turn++) { await beat(); await cron(); clock += 300000; }
console.log(JSON.stringify(pushed));
""")

    assert bool(told) is design_value("the_watchdog_reads_the_body_of_the_health_page")


S3 = ("S3_ENDPOINT", "S3_BUCKET", "S3_ACCESS_KEY", "S3_SECRET_KEY")
MODEL = ("LLM_PROVIDER", "LLM_BASE_URL", "LLM_API_KEY", "LLM_SMALL_MODEL")
BROWSER = "NEXT_PUBLIC_OTEL_EXPORTER_OTLP_ENDPOINT"
GOOGLE = ("GOOGLE_OAUTH_CLIENT_ID", "GOOGLE_OAUTH_CLIENT_SECRET")
OTLP = ("OTEL_EXPORTER_OTLP_ENDPOINT", "OTEL_SERVICE_NAME")
PANEL = ("OPENPANEL_API_URL", "OPENPANEL_CLIENT_ID")
LEASES = "PREFECT_SERVER_CONCURRENCY_LEASE_STORAGE"
RESERVATION = (ROOT / "AGENTS.md").read_text("utf-8")
FACTS = json.loads((ROOT / "formal/pinned/live_facts.json").read_text("utf-8"))["facts"]
# The start command of the container checks the schema, so the old version has stopped by then.
AT_START, BEFORE_THE_STOP = 4, 2
ROWS: dict[str, tuple[Any, Any]] = {
    "postgres": (given("DATABASE_URL"), design_value("settings_given_for_the_postgres")),
    "redis": (given("REDIS_URL"), design_value("settings_given_for_the_redis")),
    "files": (given(*S3), design_value("settings_given_for_the_object_store")),
    "link": (given("S3_PUBLIC_ENDPOINT"), design_value("settings_given_for_the_public_file_link")),
    "browser": (given(BROWSER), design_value("settings_given_for_the_browser_trace")),
    "telemetry": (given(*OTLP), design_value("settings_given_for_the_telemetry_store")),
    "jobs": (
        given("PREFECT_API_URL", "JOBS_QUEUE"),
        design_value("settings_given_for_the_job_server"),
    ),
    "model": (given(*MODEL), design_value("settings_given_for_the_model_vendor")),
    "analytics": (given(*PANEL), design_value("settings_given_for_the_product_analytics")),
    "mail": (given("NOTIFY_URLS"), design_value("settings_given_for_the_mail_vendor")),
    "sign-in": (given(*GOOGLE), design_value("settings_given_for_the_social_sign_in")),
    "grace": (seconds(DEMO["app"]), design_value("app_stop_grace_sec")),
    "lease": (
        LEASES in DEMO["prefect"]["environment"],
        design_value("job_slots_survive_a_restart"),
    ),
    "proxy": (
        SETTINGS["FORWARDED_ALLOW_IPS"] != "127.0.0.1,::1",
        design_value("the_application_trusts_the_gateway_only"),
    ),
    "sign-in limit": (
        ".ratelimit." in LABELS.lower(),
        design_value("the_gateway_limits_sign_in_by_address"),
    ),
    "schema": (
        AT_START if "start-schema" in START else BEFORE_THE_STOP,
        design_value("release_step_that_checks_the_schema"),
    ),
    "storage keys": (
        len(BY_HAND),
        design_value("storage_keys_made_by_hand_for_a_new_app"),
    ),
    "commit": (
        "is_prod_env" not in STACK["GIT_COMMIT_SHA"],
        design_value("the_commit_reported_is_the_one_in_the_image"),
    ),
    "settings hash": (
        STACK["CONFIGURATION_SHA256"] != "null",
        design_value("the_settings_hash_is_made_from_what_is_deployed"),
    ),
    "job alert": (
        any("prefect" in w.lower() for w in words("services/otlp/alert_runner.py")),
        design_value("failed_and_late_jobs_raise_an_alert"),
    ),
    "home network": (
        not check_gateway_forward_home_lan_drop(GATEWAY),
        design_value("pool_connections_to_the_home_network_are_dropped"),
    ),
    "sandbox": (
        not check_gateway_forward_home_lan_drop(GATEWAY),
        design_value("the_sandbox_is_dropped_towards_the_home_network"),
    ),
    "port forwards": (
        len(re.findall(r"\bdnat\b|\bredirect\b", nftables())),
        design_value("port_forwards_declared_by_the_code"),
    ),
    "secret inputs": (
        secret_inputs() == 0,
        design_value("no_platform_secret_reaches_state_through_an_input"),
    ),
    "write in production": (
        "release hooks against production stay read-only" not in RESERVATION,
        design_value("the_production_reservation_allows_the_check_to_write"),
    ),
    "release without the owner": (
        "approves the exact commit SHA or release tag of each production" not in RESERVATION,
        design_value("the_production_reservation_allows_an_automatic_release"),
    ),
    "repository secrets": (
        not FACTS["repo_secrets_hold_prod_creds"]["value"],
        design_value("no_production_credential_is_a_repository_secret"),
    ),
    "release owners": (
        len(owners_of("/production.json") - {"@wangzitian0"}),
        design_value("accounts_besides_the_owner_that_approve_a_held_release"),
    ),
    "uploads": (
        str(NAMES["instances"]["canary:production"]["s3_target"]).split("/")[0]
        == NAMES["instances"]["rustfs:production"]["internal_host"],
        design_value("uploads_sit_in_the_platforms_object_service"),
    ),
}


@pytest.mark.parametrize("row", ROWS)
def test_the_code_has_what_its_value_says(row: str) -> None:
    measured, stated = ROWS[row]
    assert type(measured) is type(stated) and measured == stated


def test_the_design_closes_what_it_says_and_contradicts_nothing() -> None:
    assert not grounding.at_design(ROOT)[1]


DRILLS = """
days_the_drill_without_the_old_server_lasted
drill_take_over_passed
hours_the_dirtied_staging_drill_took
hours_the_drill_on_an_empty_machine_took
hours_the_whole_staging_drill_took
seconds_the_reset_drill_took
"""
OBSERVED = """
a_fault_above_leaves_every_layer_below_healthy_and_repairable
a_machine_with_only_tailscale_completes_a_rescue
applications_stay_ready_without_telemetry
days_in_a_row_the_restore_check_ran_well
every_request_for_approval_states_background_and_impact
every_rescue_surface_opens_in_a_browser_with_nothing_installed
every_train_that_production_ran_before_was_verified_by_staging
hours_until_the_owner_starts_the_take_over
only_the_owner_holds_the_password_and_second_factor_of_cloudflare
owner_accounts_signed_in_on_a_server
receivers_that_passed_the_check_in_production
receivers_that_passed_the_check_in_staging
the_bucket_lock_is_on
the_card_is_made
the_card_needs_a_rescue_door
the_card_reads_without_a_lock
the_production_reservation_allows_an_automatic_release
the_production_reservation_allows_the_check_to_write
the_retired_login_system_runs_nowhere
"""


def test_no_drill_and_no_observation_is_counted_as_built() -> None:
    known = yaml.safe_load((ROOT / "formal/model/at_design.yaml").read_text("utf-8"))
    assert sorted(known["drills"]) == DRILLS.split()
    assert sorted(known["observed"]) == OBSERVED.split()


TAKE_OVER = "drill_take_over_passed: false  # design: true"


@pytest.mark.parametrize(
    ("old", "new", "named"),
    [
        (r"halt_pct: 85", "halt_pct: 85  # design: 95", "MOD-08.storage-lines is untrue"),
        (r"  # design: .*", "", "drill_take_over_passed is marked"),
        (r"(fork_workflows_wait_for_approval: false)  # design: true", r"\1", "R-017."),
        (r"(todo_walk_runs_daily: false)  # design: true", r"\1", "todo_walk_runs_daily is"),
        (r"(ran_well: 0)  # design: 7", r"\1  # design: 6", "R-018.one-approval is open"),
        (TAKE_OVER, TAKE_OVER + " ", "no value"),
        (TAKE_OVER, TAKE_OVER.replace("true", "12 hours"), "no value"),
        (TAKE_OVER, TAKE_OVER.replace("# design", "#design"), "no value"),
        (TAKE_OVER, TAKE_OVER.replace("true", "12"), "false cannot become 12"),
        (TAKE_OVER, TAKE_OVER + "\n    # no_such_value: 1  # design: 2", "no value"),
    ],
)
def test_a_wrong_or_missing_target_is_named(old: str, new: str, named: str, tmp_path: Path) -> None:
    shutil.copytree(ROOT / "formal", tmp_path / "formal")
    for file in (tmp_path / "formal/model").rglob("*.yaml"):
        file.write_text(re.sub(old, new, file.read_text("utf-8")), encoding="utf-8")

    assert any(named in line for line in grounding.at_design(tmp_path)[1])
