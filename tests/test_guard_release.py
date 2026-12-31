"""What has to hold on the way to production: the pin, the release jobs and their data (#496).

Each test reads the real files, then breaks a copy of them and expects a finding.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from lib.release_tasks import RELEASE_TASKS, RELEASE_TRAIN_HOOKS
from lib.repo_reading.inventory import validate_production_json
from lib.ssot import (
    FOLLOW_MAIN_TIERS,
    REPO_ROOT,
    load_facts,
    load_yaml_text,
    machines_by_tier,
)
from tests.test_guard_isolation_repo import SECRET_REF, _copy, _findings, _stale

IAC = ".github/workflows/iac.yml"
WRAPPER = ".github/actions/iac/run_iac_stack.sh"
PLAN_WORKFLOW = ".github/workflows/iac-plan.yml"
LIVE_FACTS = "formal/pinned/live_facts.json"
FOLLOW_SCRIPT = "scripts/ansible_pull_run.sh"


def _workflows(root: Path) -> dict[str, dict]:
    files = sorted((root / ".github" / "workflows").glob("*.y*ml"))
    assert files, "no workflow was read"
    return {p.name: load_yaml_text(p.read_text(encoding="utf-8")) for p in files}


def _iac(root: Path) -> dict:
    return _workflows(root)["iac.yml"]


# --- R-017 ------------------------------------------------------------------------------------


def _repository_secrets(root: Path) -> list[str]:
    """A repository secret is read by a job that takes no environment.

    Whether the repository holds one is not in the files: the last recorded reading says so.
    """
    reading = json.loads((root / LIVE_FACTS).read_text(encoding="utf-8"))["facts"]
    reading = reading["repo_secrets_hold_prod_creds"]
    found = _stale(reading["observed_on"])
    if reading["value"] is not False:
        found.append(f"the last reading of the repository secrets: {reading}")
    judged = 0
    for file, workflow in _workflows(root).items():
        for name, job in workflow["jobs"].items():
            if job.get("environment") or "uses" in job:
                continue
            judged += 1
            read = set(SECRET_REF.findall(json.dumps(job)))
            found += [f"{file}:{name} reads {key}" for key in sorted(read - {"GITHUB_TOKEN"})]
    return found if judged else ["no job without an environment was read"]


def test_no_repo_prod_secrets(tmp_path: Path) -> None:
    reading = (
        '"value": {},\n      "observed_on": "2026-12-26",\n'
        '      "source": "GitHub API: actions/secrets'
    )
    _findings(
        _repository_secrets,
        tmp_path,
        (".github/workflows", LIVE_FACTS),
        (LIVE_FACTS, reading.format("false"), reading.format("true")),
        (IAC, "needs.preview.outputs.manifest }}", "secrets.OPENBAO_TOKEN }}"),
        *(
            (
                LIVE_FACTS,
                reading.format("false"),
                reading.format("false").replace("2026-12-26", day),
            )
            for day in ("2000-01-01", "2999-01-01")
        ),
    )


# --- R-018: one pin ---------------------------------------------------------------------------


def _unpinned_production(root: Path) -> list[str]:
    assert (root / ".git").exists(), "the pin can only be judged against a history"
    found = validate_production_json(root / "production.json", repo_root=root)
    if found:
        return found
    facts = load_facts(root / "facts.yaml")
    pin = json.loads((root / "production.json").read_text(encoding="utf-8"))["iac"]
    followers = set(machines_by_tier(facts, FOLLOW_MAIN_TIERS))
    pinned = sorted(set(facts["machines"]) - followers)
    assert pinned, "no production host was read"
    for host in pinned:
        if facts["machines"][host].get("follow") is not None:
            found.append(f"{host} must not set follow")
        command = ["bash", str(root / FOLLOW_SCRIPT), "--resolve-only"]
        command += ["--source-dir", str(root), "--host", host]
        done = subprocess.run(command, capture_output=True, text=True, check=False)
        if done.returncode != 0 or pin not in done.stdout:
            found.append(f"{host} does not follow the pinned commit")
    return found


def _git(repo: Path, *args: str) -> str:
    identity = ["-c", "user.name=test", "-c", "user.email=test@users.noreply.github.com"]
    command = ["git", "-C", str(repo), *identity, *args]
    return subprocess.run(command, check=True, capture_output=True, text=True).stdout.strip()


def _pinned_tree(tmp_path: Path) -> tuple[Path, str]:
    """A copy with a history of its own, whose pin is a commit of that history."""
    tree = _copy(tmp_path, "facts.yaml", "names.json", "production.json", FOLLOW_SCRIPT, "lib")
    _git(tree, "init", "-q", "-b", "main")
    _git(tree, "add", "-A")
    _git(tree, "commit", "-q", "-m", "code")
    pin = _git(tree, "rev-parse", "HEAD")
    path = tree / "production.json"
    release = json.loads(path.read_text(encoding="utf-8")) | {"iac": pin}
    path.write_text(json.dumps(release), encoding="utf-8")
    _git(tree, "commit", "-q", "-a", "-m", "release")
    return tree, pin


def test_single_iac_pointer(tmp_path: Path) -> None:
    assert _unpinned_production(REPO_ROOT) == []
    tree, pin = _pinned_tree(tmp_path)
    assert _unpinned_production(tree) == []
    _git(tree, "checkout", "-q", "--orphan", "other")
    _git(tree, "commit", "-q", "-m", "not on main")
    stray = _git(tree, "rev-parse", "HEAD")
    _git(tree, "checkout", "-q", "-f", "main")
    breaks = (
        ("production.json", pin, "0" * 40),
        ("production.json", pin, stray),
        ("production.json", pin, "main"),
        ("production.json", '"train":', '"hosts": {}, "train":'),
        ("facts.yaml", "  prod00:\n", "  prod00:\n    follow: main\n"),
        (FOLLOW_SCRIPT, "set -", 'if [ "$1" = --resolve-only ]; then echo main; exit 0; fi\nset -'),
    )
    for rel, old, new in breaks:
        path = tree / rel
        text = path.read_text(encoding="utf-8")
        assert old in text, f"{rel} has no {old!r} to break"
        path.write_text(text.replace(old, new, 1), encoding="utf-8")
        assert _unpinned_production(tree), f"not found: {rel}: {new!r}"
        path.write_text(text, encoding="utf-8")


# --- R-018: the apply runs what was approved ----------------------------------------------------

STUB = """import json, os, sys
keys = ("REQUIRE_PR_CHANGESET_MATCH", "GITHUB_COMMIT_SHA")
with open(os.environ["STUB_LOG"], "a", encoding="utf-8") as log:
    log.write(json.dumps([sys.argv[1], {k: os.environ.get(k, "") for k in keys}]) + "\\n")
"""
APPROVED = "a" * 40
PR_HEAD = "b" * 40


def _applies_of_a_step(step: dict, work: Path) -> list[dict]:
    """Run the script of a stack step as a release does, with a wrapper that only records."""
    work.mkdir()
    (work / "stub.py").write_text(STUB, encoding="utf-8")
    (work / "run_iac_stack.sh").write_text(
        f'exec "{sys.executable}" "{work / "stub.py"}" "$@"\n', encoding="utf-8"
    )
    env = {"PATH": os.environ["PATH"], "HOME": str(work)}
    env.update(dict.fromkeys(step["env"], "dummy"))
    env.update(RUNNER_TEMP=str(work), STUB_LOG=str(work / "log"), EVENT_NAME="push")
    env.update(TARGET_ACTION="", SHA=APPROVED, REPO="owner/repo", CONFIRM_DESTROY_TARGETS="")
    # The step makes its plan file through the wrapper, so it is made here for the recorder.
    (work / "tfplan").mkdir()
    for name in (
        "10-base",
        "15-secrets-prod",
        "10-base-nodes",
        "20-platform",
        "30-apps-production",
    ):
        (work / "tfplan" / f"{name}.tfplan").write_text("plan", encoding="utf-8")
    subprocess.run(["bash", "-c", step["run"]], cwd=REPO_ROOT, env=env, capture_output=True)
    log = work / "log"
    calls = log.read_text(encoding="utf-8").splitlines() if log.exists() else []
    return [env for command, env in map(json.loads, calls) if command == "apply"]


def _marker_refused(root: Path, work: Path) -> list[str]:
    """The wrapper applies only a change set that the release PR recorded before its merge."""
    work.mkdir()
    plan = work / "plan.json"
    plan.write_text('{"resource_changes": []}', encoding="utf-8")
    base = {"PATH": f"{work}:{os.environ['PATH']}", "HOME": str(work), "REPO_ROOT": str(root)}
    base["STATE_ENCRYPTION_KEY"] = "test-only-key-of-sixteen"
    wrapper = ["bash", str(root / WRAPPER)]
    digest = subprocess.run(
        [*wrapper, "plan-changeset-sha256", str(plan)],
        env=base,
        capture_output=True,
        text=True,
        check=True,
    ).stdout.strip()
    stack = "stacks/20-platform"
    marker = f"- Plan changeset (`{stack}` head=`{PR_HEAD}` iac=`{APPROVED}`): `{digest}`"
    pull = {"number": 1, "merged_at": "2026-01-02T00:00:00Z", "merge_commit_sha": APPROVED}
    pull |= {"base": {"ref": "main"}, "head": {"sha": PR_HEAD}}

    def accepts(body: str, author: str, edited: str, changed: str) -> bool:
        comment = {"user": {"login": author}, "updated_at": edited, "body": body}
        answers = {"pulls": [pull], "files": [{"filename": changed}], "comments": [comment]}
        (work / "answers.json").write_text(json.dumps(answers), encoding="utf-8")
        (work / "gh").write_text(
            f"#!{sys.executable}\nimport json, sys\n"
            f"answers = json.load(open({str(work / 'answers.json')!r}))\n"
            "url = [a for a in sys.argv if a.startswith('repos/')][0].split('?')[0]\n"
            "print(json.dumps(answers[url.rsplit('/', 1)[1]]))\n",
            encoding="utf-8",
        )
        (work / "gh").chmod(0o755)
        env = base | {"PLAN_BIND_SHA": APPROVED, "GITHUB_COMMIT_SHA": APPROVED}
        env |= {"GITHUB_TOKEN": "x", "REPO": "owner/repo"}
        command = [*wrapper, "verify-pr-changeset", stack, str(plan)]
        return subprocess.run(command, env=env, capture_output=True).returncode == 0

    bot, before, after = "github-actions[bot]", "2026-01-01T00:00:00Z", "2026-01-03T00:00:00Z"
    cases = {
        "the recorded change set is refused": not accepts(marker, bot, before, "production.json"),
        "another change set passes": accepts(
            marker.replace(digest, "0" * 64), bot, before, "production.json"
        ),
        "a comment of another author passes": accepts(marker, "someone", before, "production.json"),
        "a comment edited after the merge passes": accepts(marker, bot, after, "production.json"),
        "a PR that releases nothing passes": accepts(marker, bot, before, "README.md"),
        "a plan of an older head passes": accepts(
            marker.replace(PR_HEAD, "c" * 40), bot, before, "production.json"
        ),
        "a plan of another commit passes": accepts(
            marker.replace(f"iac=`{APPROVED}", "iac=`" + "c" * 40), bot, before, "production.json"
        ),
    }
    return [name for name, wrong in cases.items() if wrong]


def _apply_without_approval(root: Path, work: Path) -> list[str]:
    work.mkdir()
    steps = _iac(root)["jobs"]["production"]["steps"]
    verify = [s for s in steps if "train.py verify-release production.json" in s.get("run", "")]
    found = []
    if [s.get("if") for s in verify] != ["github.event_name == 'push' || inputs.action == 'apply'"]:
        found.append("a release is not checked against its train before it is applied")
    stacks = [s for s in steps if str(s.get("name", "")).startswith("Run stacks/")]
    for index, step in enumerate(stacks):
        applies = _applies_of_a_step(step, work / str(index))
        if applies != [{"REQUIRE_PR_CHANGESET_MATCH": "1", "GITHUB_COMMIT_SHA": APPROVED}]:
            found.append(f"{step['name']} applies without the release check: {applies}")
    # The plan of a release PR records the head of that PR, which the apply then compares.
    plan = (root / PLAN_WORKFLOW).read_text(encoding="utf-8")
    bound = "PR_BRANCH_HEAD_SHA: ${{ github.event.pull_request.head.sha }}"
    if bound not in plan or re.findall(r"PR_HEAD_SHA=(\S+)", plan) != ['${PR_BRANCH_HEAD_SHA}"']:
        found.append("the plan is not bound to the head of its pull request")
    if len(stacks) < 5:
        found.append(f"only {len(stacks)} production stack steps were read")
    branch = (root / WRAPPER).read_text(encoding="utf-8").split("\n  apply)\n")[-1]
    guard = re.search(
        r'if \[ "\$\{REQUIRE_PR_CHANGESET_MATCH:-0\}" = "1" \]; then\n(?:\s*#.*\n)*'
        r"\s*unset EXPECTED_CHANGESET_SHA256 EXPECTED_PR_HEAD_SHA\n\s*verify_pr_changeset ",
        branch,
    )
    if not guard or "apply -input=false" in branch[: guard.start()]:
        found.append("the wrapper can apply before it compares the change set")
    return found + _marker_refused(root, work / "marker")


VERIFY_RELEASE = "python3 .github/actions/iac/train.py verify-release production.json"


def test_prod_train_tag_dual_approval(tmp_path: Path) -> None:
    parts = (".github", "facts.yaml", "lib")
    assert _apply_without_approval(REPO_ROOT, tmp_path / "real") == []
    breaks = (
        (IAC, 'REQUIRE_PR_CHANGESET_MATCH="1" \\', 'REQUIRE_PR_CHANGESET_MATCH="0" \\'),
        (
            IAC,
            VERIFY_RELEASE + "\n\n      - name: Verify CI",
            "true\n\n      - name: Verify CI",
        ),
        (WRAPPER, '      verify_pr_changeset "$ARG2" "$tmp_dir/plan.json"\n', "      :\n"),
        (WRAPPER, 'if [ "$expected_cs" != "$actual_cs" ]; then', "if false; then"),
        (WRAPPER, ".updated_at <= $merged", "true"),
        (PLAN_WORKFLOW, "github.event.pull_request.head.sha }}", "github.sha }}"),
        (PLAN_WORKFLOW, "PR_HEAD_SHA=${PR_BRANCH_HEAD_SHA}", "PR_HEAD_SHA=${GITHUB_SHA}"),
    )
    for index, (rel, old, new) in enumerate(breaks):
        tree = _copy(tmp_path, *parts)
        text = (tree / rel).read_text(encoding="utf-8")
        assert old in text, f"{rel} has no {old!r} to break"
        (tree / rel).write_text(text.replace(old, new, 1), encoding="utf-8")
        assert _apply_without_approval(tree, tmp_path / f"run{index}"), f"not found: {old!r}"


# --- R-018: what is public is pinned ------------------------------------------------------------


def _unpinned_public_routes(root: Path) -> list[str]:
    facts = load_facts(root / "facts.yaml")
    names = json.loads((root / "names.json").read_text(encoding="utf-8"))
    pins = json.loads((root / "production.json").read_text(encoding="utf-8"))["apps"]
    shared = {k for k, s in names["shared"].items() if s.get("public_label")}
    shared |= {f"{k}:ingest" for k, s in names["shared"].items() if s.get("ingest_host")}
    routes = [str(k) for k in facts.get("public_routes") or ()]
    found = [] if routes else ["no public route was read"]
    for route in routes:
        if route in shared:
            continue
        instance = names["instances"].get(route)
        if not instance or not instance.get("domain"):
            found.append(f"{route} has no name")
        elif (facts["machines"].get(instance["machine"]) or {}).get("external"):
            found.append(f"{route} is served off site")
        elif instance["env"] == "production":
            images = (pins.get(instance["app"]) or {}).get("images") or {}
            if not images or not all(
                re.fullmatch(r"sha256:[0-9a-f]{64}", d) for d in images.values()
            ):
                found.append(f"{route} serves an app that production.json does not pin")
    return found


def test_cutover_public_routes_pinned_in_prod(tmp_path: Path) -> None:
    routes = "public_routes:\n"
    _findings(
        _unpinned_public_routes,
        tmp_path,
        ("facts.yaml", "names.json", "production.json"),
        ("facts.yaml", routes, routes + "  - portal:production\n"),
        ("facts.yaml", routes, routes + "  - canary_vps:production\n"),
        ("facts.yaml", routes, routes + "  - nothing:production\n"),
        ("production.json", '"app": "sha256:', '"app": "latest:'),
    )


# --- R-020: one release at a time, never cancelled ----------------------------------------------


def _expression(template: str, **context: str) -> str:
    """A workflow string with `${{ }}` of `&&`, `||`, `==` and `format`, for one run."""

    def evaluate(match: re.Match) -> str:
        code = match[1].replace("&&", " and ").replace("||", " or ")
        code = re.sub(r"\b(github|inputs)\.(\w+)", r"\1_\2", code)
        names = {"format": lambda text, *values: text.format(*values), **context}
        return str(eval(code, {"__builtins__": {}}, names))

    return re.sub(r"\$\{\{(.*?)\}\}", evaluate, template)


def _run(event: str, action: str, run_id: str) -> dict[str, str]:
    return {
        "github_event_name": event,
        "github_ref": "refs/heads/main",
        "github_run_id": run_id,
        "inputs_action": action,
    }


APPLIES = (_run("push", "", "1"), _run("workflow_dispatch", "apply", "2"))


PLANS = (
    _run("workflow_dispatch", "plan-summary", "3"),
    _run("workflow_dispatch", "plan-summary", "4"),
)


def _releases_side_by_side(root: Path) -> list[str]:
    found = []
    for name, job in _iac(root)["jobs"].items():
        if "concurrency" in job and not str((job["concurrency"] or {}).get("group") or "").strip():
            found.append(f"{name} has no concurrency group")
    jobs = {
        f"{file}:{name}": job
        for file, workflow in _workflows(root).items()
        for name, job in workflow["jobs"].items()
        if job.get("environment") == "production" and "run_iac_stack" in json.dumps(job)
    }
    groups = set()
    if "iac.yml:production" not in jobs:
        found.append("no job that applies production was read")
    for name, job in jobs.items():
        template = str((job.get("concurrency") or {}).get("group") or "")
        if not template:
            found.append(f"{name} may run beside itself")
        releases = {_expression(template, **run) for run in APPLIES}
        groups |= releases
        # A plan that joins the lane of the releases can push a queued release out of it.
        plans = {_expression(template, **run) for run in PLANS}
        if plans & releases or len(plans) != len(PLANS):
            found.append(f"{name} puts a plan in the lane of another run: {sorted(plans)}")
    if len(groups) > 1:
        found.append(f"two releases may run at once, in {sorted(groups)}")
    return found


def test_serial_single_lane_runs(tmp_path: Path) -> None:
    group = "group: iac-production-${{ "
    # The end of the group of the production job, told apart from staging by what follows.
    tail = (
        "format('plan-{{0}}', github.run_id) || {} }}}}\n      cancel-in-progress: false\n"
        "    runs-on: ubuntu-latest\n    timeout-minutes: 45"
    )
    _findings(
        _releases_side_by_side,
        tmp_path,
        (".github/workflows",),
        (IAC, tail.format("'apply'"), tail.format("github.run_id")),
        (
            IAC,
            tail.format("'apply'"),
            tail.format("'apply'").replace("format('plan-{0}', github.run_id)", "'apply'"),
        ),
        (IAC, group, "group: ${{ github.run_id }}-${{ "),
        (IAC, group, "gruop: iac-production-${{ "),
    )


def _cancellable_releases(root: Path) -> list[str]:
    workflow = _iac(root)
    blocks = {"the workflow": workflow.get("concurrency")}
    blocks |= {n: j["concurrency"] for n, j in workflow["jobs"].items() if "concurrency" in j}
    found = [
        f"{name} cancels a running release"
        for name, block in blocks.items()
        if not isinstance(block, dict) or block.get("cancel-in-progress") is not False
    ]
    # GitHub drops a queued run of a group when a later one joins it.
    group = str((blocks["the workflow"] or {}).get("group") or "")
    if not group or _expression(group, **_run("push", "", "1")) == _expression(
        group, **_run("push", "", "2")
    ):
        found.append("a later push can drop a queued release")
    return found


def test_no_cancel_in_progress(tmp_path: Path) -> None:
    top = "cancel-in-progress: false\n\njobs:"
    _findings(
        _cancellable_releases,
        tmp_path,
        (".github/workflows",),
        (IAC, top, "cancel-in-progress: true\n\njobs:"),
        (
            IAC,
            "|| 'apply' }}\n      cancel-in-progress: false",
            "|| 'apply' }}\n      cancel-in-progress: true",
        ),
        (IAC, "format('{0}-{1}', github.ref, github.run_id)", "github.ref"),
    )


# --- R-020: no way back behind production --------------------------------------------------------


def _version(text: str) -> tuple[int, ...]:
    return tuple(int(part) for part in text.removeprefix("v").split("."))


def _candidates_behind_production(root: Path) -> list[str]:
    """Each image that production pins is, in the compose file a train carries, as new or newer."""
    pins = json.loads((root / "production.json").read_text(encoding="utf-8"))["apps"]
    found = [] if pins else ["no pinned app was read"]
    for app, pin in pins.items():
        path = root / "services" / app / "compose.yaml"
        if not path.is_file():
            found.append(f"{app} has no compose file")
            continue
        services = load_yaml_text(path.read_text(encoding="utf-8"))["services"]
        for component in pin["images"]:
            image = str((services.get(component) or {}).get("image") or "")
            match = re.fullmatch(r".+:(v\d+\.\d+\.\d+)@sha256:[0-9a-f]{64}", image)
            if not match:
                found.append(f"{app}.{component} has no version to compare: {image!r}")
            elif _version(match[1]) < _version(pin["version"]):
                found.append(f"{app}.{component} {match[1]} is behind {pin['version']}")
    return found


def test_red_rollback_ge_prod_pin(tmp_path: Path) -> None:
    pin = json.loads((REPO_ROOT / "production.json").read_text(encoding="utf-8"))["apps"]["canary"]
    version = f'"version": "{pin["version"]}"'
    _findings(
        _candidates_behind_production,
        tmp_path,
        ("production.json", "services/canary/compose.yaml"),
        ("production.json", version, '"version": "v99.0.0"'),
        ("production.json", '"app": "sha256:', '"gone": "sha256:'),
        ("services/canary/compose.yaml", "infra2-canary-todo:v", "infra2-canary-todo:latest-v"),
    )


# --- R-020: production data and production hooks -------------------------------------------------

# Where production keeps data, and the tools that would carry it elsewhere.
PRODUCTION_DATA = (
    "/srv/infra3-prod",
    "/srv/rustfs/data",
    "/srv/backup",
    "pg_restore",
    "pg_dump",
    "storage_backup.sh",
)


def _production_data_in_staging(root: Path) -> list[str]:
    files = [root / "scripts" / "staging_reset.sh", root / IAC]
    files += sorted((root / "stacks" / "30-apps" / "staging").glob("*.tf"))
    assert len(files) > 2, "the staging stack was not read"
    return [
        f"{path.name} reaches {token}"
        for path in files
        for token in PRODUCTION_DATA
        if token in path.read_text(encoding="utf-8")
    ]


def test_staging_no_full_prod_dump(tmp_path: Path) -> None:
    reset = "scripts/staging_reset.sh"
    stack = "stacks/30-apps/staging/main.tf"
    _findings(
        _production_data_in_staging,
        tmp_path,
        (reset, IAC, "stacks/30-apps/staging"),
        (reset, "", "\nrsync prod00:/srv/infra3-prod/ /srv/infra3-staging/\n"),
        (reset, "", "\npg_restore -d app /tmp/dump\n"),
        (stack, "", '\nlocals {\n  data = "/srv/rustfs/data"\n}\n'),
        (IAC, "bash .github/actions/iac/run_iac_stack.sh preview-teardown", "pg_dump app"),
    )


FORBIDDEN_IN_PRODUCTION = ("staging_reset.sh", "app_verify", "app_benchmark", "rm -rf /srv/")


def _writing_production_hooks(
    root: Path,
    hooks: Mapping[Any, tuple[str, ...]] = RELEASE_TRAIN_HOOKS,
    tasks: Mapping[str, Any] = RELEASE_TASKS,
) -> list[str]:
    found: list[str] = []
    writing = []
    for (env, event, phase), names in hooks.items():
        if env != "production":
            continue
        for name in names:
            if name not in tasks:
                found.append(f"{event}.{phase} runs an unknown task {name}")
            elif tasks[name].writes:
                writing.append((event, phase, name))
    if writing != [("deploy", "op", "stack_converge")]:
        found.append(f"production hooks that write: {writing}")
    jobs = _iac(root)["jobs"]
    steps = [s for n in ("production", "production-accept") for s in jobs[n]["steps"]]
    found += [
        f"a production step runs {word}"
        for step in steps
        for word in FORBIDDEN_IN_PRODUCTION
        if word in step.get("run", "")
    ]
    return found


def test_prod_hooks_strictly_readonly(tmp_path: Path) -> None:
    _findings(
        _writing_production_hooks,
        tmp_path,
        (".github/workflows",),
        (
            IAC,
            'iac_sha="$(jq -r',
            'bash scripts/staging_reset.sh --remote\n          iac_sha="$(jq -r',
        ),
    )
    post = ("production", "deploy", "post")
    for name in ("app_verify", "staging_seed_reset", "not_a_task"):
        hooks = {**RELEASE_TRAIN_HOOKS, post: (name,)}
        assert _writing_production_hooks(REPO_ROOT, hooks), name
