"""The release train: `preview` issues it, `staging` and `production` deploy it (#287).

The step scripts of iac.yml and `train.py` run for real against a local git remote. Only `gh` is a
stub: it writes tag objects and refs into that remote and answers the Actions API from a file.
"""

from __future__ import annotations

import fnmatch
import importlib.util
import json
import os
import re
import shutil
import subprocess
from pathlib import Path

import pytest
import yaml

from formal.model.extractors.release_train import extract_release_train_facts

ROOT = Path(__file__).resolve().parents[1]
WORKFLOW = yaml.safe_load((ROOT / ".github" / "workflows" / "iac.yml").read_text("utf-8"))
JOBS = WORKFLOW["jobs"]
TRIGGERS = WORKFLOW.get("on", WORKFLOW.get(True))
TRAIN_PY = ROOT / ".github" / "actions" / "iac" / "train.py"

_spec = importlib.util.spec_from_file_location("release_train_cli", TRAIN_PY)
train = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(train)

APPS = {"canary": {"version": "v1.0.0", "images": {"app": "sha256:" + "a" * 64}}}
NEW_APPS = {"canary": {"version": "v1.0.1", "images": {"app": "sha256:" + "b" * 64}}}

FACTS = {
    "apps": {
        "canary": {
            "repo": "sdk",
            "envs": ["staging", "production"],
            "accept": {"metric": "canary.todo.operations"},
        },
        "todo": {"repo": "todo", "envs": ["staging"]},  # no compose file until a commit adds one
        "rustfs": {"envs": ["staging", "production"]},  # not released from a repository
        "vps": {"repo": "sdk", "envs": ["production"]},  # no preview instance
    }
}


def _compose(app: dict) -> str:
    image = f"ghcr.io/x/app:{app['version']}@{app['images']['app']}"
    return f"services:\n  app:\n    image: &i {image}\n  worker:\n    image: *i\n"


_GH_STUB = """#!/usr/bin/env python3
import json, os, subprocess, sys
assert sys.argv[1] == "api"
path, fields = sys.argv[2], dict(arg.split("=", 1) for arg in sys.argv[4::2])
origin, state = os.environ["STUB_ORIGIN"], os.environ["STUB_STATE"]
with open(os.path.join(state, "calls"), "a") as log:
    log.write(path + "\\n")
def git(*args, text=None):
    command = ["git", "-C", origin, *args]
    return subprocess.run(command, capture_output=True, text=True, input=text)
if path.endswith("/git/tags"):
    body = (f"object {fields['object']}\\ntype commit\\ntag {fields['tag']}\\n"
            f"tagger t <t@users.noreply.github.com> 0 +0000\\n\\n{fields['message']}")
    sha = git("hash-object", "-t", "tag", "-w", "--stdin", text=body).stdout.strip()
    print(json.dumps({"sha": sha}))
elif path.endswith("/git/refs"):
    taken = os.environ.get("STUB_TAKEN")  # another run takes this name just before the call
    if taken and fields["ref"] == f"refs/tags/{taken}":
        git("update-ref", fields["ref"], os.environ["STUB_TAKEN_AT"], "0" * 40)
    if git("update-ref", fields["ref"], fields["sha"], "0" * 40).returncode:
        sys.exit("gh: Reference already exists (HTTP 422)")
    print("{}")
else:
    with open(os.path.join(state, "actions.json")) as file:
        actions = json.load(file)
    if "/jobs" in path:
        run_id = path.split("/actions/runs/")[1].split("/")[0]
        print(json.dumps({"jobs": actions["jobs"][run_id]}))
    else:
        print(json.dumps({"workflow_runs": actions["runs"]}))
"""


def _git(repo: Path, *args: str) -> str:
    identity = ["-c", "user.name=test", "-c", "user.email=test@users.noreply.github.com"]
    command = ["git", "-C", str(repo), *identity, *args]
    return subprocess.run(command, check=True, capture_output=True, text=True).stdout.strip()


def _step(job: str, start: str) -> dict:
    (step,) = [s for s in JOBS[job]["steps"] if str(s.get("name", "")).startswith(start)]
    return step


class Remote:
    """A repository on a local remote; each job runs in a fresh clone, as on a runner."""

    def __init__(self, tmp: Path) -> None:
        self.tmp = tmp
        self.origin = tmp / "origin.git"
        self.work = tmp / "work"
        self.runs = 0
        _git(tmp, "init", "-q", "--bare", "-b", "main", str(self.origin))
        _git(tmp, "clone", "-q", str(self.origin), str(self.work))
        (self.work / ".github" / "actions" / "iac").mkdir(parents=True)
        shutil.copy2(TRAIN_PY, self.work / ".github" / "actions" / "iac" / "train.py")
        self.write("facts.yaml", yaml.safe_dump(FACTS))
        for name in ("canary", "vps"):
            self.write(f"services/{name}/compose.yaml", _compose(APPS["canary"]))
        self.write("services/rustfs/compose.yaml", "services:\n  s3:\n    image: s3:1.0.0\n")
        self.commit("code")
        (tmp / "bin").mkdir()
        (tmp / "bin" / "gh").write_text(_GH_STUB, encoding="utf-8")
        (tmp / "bin" / "gh").chmod(0o755)
        self.actions()

    def write(self, path: str, text: str) -> None:
        (self.work / path).parent.mkdir(parents=True, exist_ok=True)
        (self.work / path).write_text(text, encoding="utf-8")

    def commit(self, name: str, release: dict | None = None) -> str:
        if release:
            (self.work / "production.json").write_text(json.dumps(release), encoding="utf-8")
        else:
            (self.work / "note").write_text(name, encoding="utf-8")
        _git(self.work, "add", "-A")
        _git(self.work, "commit", "-q", "-m", name)
        _git(self.work, "push", "-q", "origin", "HEAD:main")
        return _git(self.work, "rev-parse", "HEAD")

    def old_train(self, name: str, message: str | None = None) -> dict:
        """A release as the old `production` job left it: committed, applied, then tagged."""
        release = {"train": name, "iac": _git(self.work, "rev-parse", "HEAD"), "apps": APPS}
        self.commit(f"release {name}", release)
        _git(self.work, "tag", *(["-a", "-m", message] if message else []), name)
        _git(self.work, "push", "-q", "origin", name)
        return release

    def actions(self, runs: list | None = None, jobs: dict | None = None) -> None:
        state = json.dumps({"runs": runs or [], "jobs": jobs or {}})
        (self.tmp / "actions.json").write_text(state, encoding="utf-8")

    def run(self, step: dict, sha: str, release: dict | None = None, **env: str):
        """Run one workflow step at `sha`; return the result, the step outputs and the clone."""
        self.runs += 1
        clone = self.tmp / f"run-{self.runs}"
        _git(self.tmp, "clone", "-q", str(self.origin), str(clone))
        _git(clone, "checkout", "-q", "--detach", sha)
        if release:  # as the merge commit of a release PR holds it
            (clone / "production.json").write_text(json.dumps(release), encoding="utf-8")
        temp = self.tmp / f"temp-{self.runs}"
        temp.mkdir()
        shutil.copy2(TRAIN_PY, temp / "train.py")
        if release:
            (temp / "production.json").write_text(json.dumps(release), encoding="utf-8")
        output = temp / "output"
        output.touch()
        done = subprocess.run(
            ["bash", "-c", step["run"]],
            cwd=clone,
            env={
                "PATH": f"{self.tmp / 'bin'}:{os.environ['PATH']}",
                "HOME": str(self.tmp),
                "GH_TOKEN": "stub",
                "REPO": "owner/repo",
                "GITHUB_SHA": sha,
                "GITHUB_OUTPUT": str(output),
                "RUNNER_TEMP": str(temp),
                "STUB_ORIGIN": str(self.origin),
                "STUB_STATE": str(self.tmp),
                **env,
            },
            capture_output=True,
            text=True,
        )
        outputs = dict(line.split("=", 1) for line in output.read_text("utf-8").splitlines())
        return done, outputs, clone

    def issue(self, sha: str, apps: dict = APPS, **env: str):
        manifest = env.pop("MANIFEST", json.dumps({"iac": sha, "apps": apps}))
        done, outputs, _ = self.run(_step("train", "Issue"), sha, MANIFEST=manifest, **env)
        return done, outputs.get("tag")

    def tags(self) -> list[str]:
        return _git(self.origin, "tag", "--list").split()

    def message(self, name: str) -> dict:
        return json.loads(
            _git(self.origin, "for-each-ref", "--format=%(contents)", f"refs/tags/{name}")
        )

    def verify(self, release: dict, head: str = "main"):
        step = _step("validate", "Refuse a release")
        return self.run(step, _git(self.origin, "rev-parse", head), release)[0]


def test_the_first_train_follows_the_tags_made_before_trains_carried_a_manifest(
    tmp_path: Path,
) -> None:
    remote = Remote(tmp_path)
    remote.old_train("train-0.1.0", message="release train-0.1.0")
    remote.old_train("train-0.2.9")
    remote.old_train("train-0.2.15")
    verified = remote.commit("a change")

    done, tag = remote.issue(verified)

    assert done.returncode == 0, done.stderr
    assert tag == "train-0.2.16"
    assert _git(remote.origin, "cat-file", "-t", f"refs/tags/{tag}") == "tag"
    assert _git(remote.origin, "rev-parse", f"{tag}^{{commit}}") == verified
    assert remote.message(tag) == {"train": tag, "iac": verified, "apps": APPS}
    # One definition: the message is a production.json.
    assert train.check_manifest(remote.message(tag))


def test_only_a_change_gets_a_new_train(tmp_path: Path) -> None:
    remote = Remote(tmp_path)
    first = remote.commit("first")
    assert remote.issue(first)[1] == "train-0.0.1"

    again, tag = remote.issue(first)
    assert again.returncode == 0 and "TRAIN_NO_DIFF" in again.stdout, again.stderr
    assert tag == "train-0.0.1" and remote.tags() == ["train-0.0.1"]

    assert remote.issue(first, NEW_APPS)[1] == "train-0.0.2"  # the same commit, another image
    assert remote.issue(remote.commit("second"), NEW_APPS)[1] == "train-0.0.3"


def test_a_run_of_an_older_commit_issues_no_train(tmp_path: Path) -> None:
    remote = Remote(tmp_path)
    older = remote.commit("older")
    newer = remote.commit("newer")
    remote.issue(newer)

    done, tag = remote.issue(older)

    assert done.returncode == 0 and "TRAIN_STALE" in done.stdout, done.stderr
    assert tag == "" and remote.tags() == ["train-0.0.1"]


def test_a_number_that_another_run_takes_is_left_to_it(tmp_path: Path) -> None:
    remote = Remote(tmp_path)
    older = remote.commit("older")
    newer = remote.commit("newer")

    done, tag = remote.issue(newer, STUB_TAKEN="train-0.0.1", STUB_TAKEN_AT=older)

    assert done.returncode == 0 and tag == "train-0.0.2", done.stdout + done.stderr
    assert _git(remote.origin, "rev-parse", "train-0.0.1^{commit}") == older  # never moved


@pytest.mark.parametrize(
    "manifest",
    [
        {"iac": "0" * 40, "apps": APPS},
        {"iac": "HEAD", "apps": {}},
        {"iac": "HEAD", "apps": APPS, "train": "train-9.9.9"},
    ],
    ids=["another-commit", "no-apps", "names-its-own-number"],
)
def test_a_manifest_that_preview_did_not_verify_is_refused(tmp_path: Path, manifest: dict) -> None:
    remote = Remote(tmp_path)
    head = remote.commit("work")
    text = json.dumps(manifest).replace("HEAD", head)

    done, tag = remote.issue(head, MANIFEST=text)

    assert done.returncode != 0 and "FAIL:" in done.stderr, done.stdout
    assert tag is None and remote.tags() == []


def test_a_preview_that_wrote_no_manifest_hands_on_nothing_and_fails(tmp_path: Path) -> None:
    step = _step("preview", "Hand the verified manifest")
    output = tmp_path / "output"
    env = {"PATH": os.environ["PATH"], "RUNNER_TEMP": str(tmp_path), "GITHUB_OUTPUT": str(output)}

    def run() -> int:  # the shell of a `run:` step with no `shell:` key
        return subprocess.run(["bash", "-e", "-c", step["run"]], env=env, check=False).returncode

    assert run() != 0 and not output.exists()
    (tmp_path / "train-candidate.json").write_text('{"iac": "x",\n "apps": {}}\n', "utf-8")
    assert run() == 0
    assert output.read_text("utf-8") == 'manifest={"iac":"x","apps":{}}\n'


def test_staging_checks_out_the_train_issued_for_its_commit(tmp_path: Path) -> None:
    remote = Remote(tmp_path)
    issued = remote.commit("issued")
    remote.issue(issued)
    later = remote.commit("never previewed")
    step = _step("staging", "Check out the release train")

    done, _, clone = remote.run(step, issued)
    assert done.returncode == 0, done.stderr
    assert "PASS: staging deploys train-0.0.1" in done.stdout
    assert _git(clone, "rev-parse", "HEAD") == issued

    refused, _, _ = remote.run(step, later)
    assert refused.returncode != 0
    assert "no release train is issued for" in refused.stderr


def _run_record(
    sha: str, *, branch: str = "main", event: str = "push", run_id: int = 1, updated: int = 59
) -> dict:
    return {
        "id": run_id,
        "updated_at": f"2026-01-01T00:{updated:02d}:59Z",
        "head_sha": sha,
        "head_branch": branch,
        "event": event,
        "html_url": f"https://example.invalid/runs/{run_id}",
    }


def _staging(
    conclusion: str = "success", accept: str | None = "success", at: int = 1, attempt: int = 1
) -> dict:
    """One execution of the `staging` job, as the jobs API gives it."""
    steps = [{"name": "Run staging app stacks", "conclusion": conclusion}]
    if accept:
        steps.append({"name": train.ACCEPT_STEP, "conclusion": accept})
    return {
        "name": "staging",
        "id": at,
        "run_attempt": attempt,
        "started_at": f"2026-01-01T00:{at:02d}:00Z",
        "conclusion": conclusion,
        "steps": steps,
    }


ACCEPTED = [_staging()]


def _issued(tmp_path: Path) -> tuple[Remote, dict]:
    remote = Remote(tmp_path)
    verified = remote.commit("verified")
    remote.issue(verified)
    return remote, remote.message("train-0.0.1")


@pytest.mark.parametrize("event", ["push", "workflow_dispatch"])
def test_a_release_of_a_train_that_staging_verified_passes(tmp_path: Path, event: str) -> None:
    remote, release = _issued(tmp_path)
    run = _run_record(release["iac"], event=event)
    remote.actions([run], {"1": ACCEPTED})

    done = remote.verify(release)

    assert done.returncode == 0, done.stderr
    assert "was verified by staging in https://example.invalid/runs/1" in done.stdout
    assert f"head_sha={release['iac']}" in (tmp_path / "calls").read_text("utf-8")


@pytest.mark.parametrize(
    ("record", "jobs"),
    [
        (None, None),
        ({}, [_staging("failure", "failure")]),
        ({}, [_staging("skipped", None) | {"steps": []}]),
        ({}, [_staging(accept=None)]),
        ({}, [_staging(accept="skipped")]),
        ({}, [_staging(), _staging("failure", "skipped", at=2, attempt=2)]),
        ({}, [_staging(), _staging(None, None, at=2, attempt=2)]),
        ({"branch": "feature"}, ACCEPTED),
        ({"event": "pull_request"}, ACCEPTED),
        ({"sha": "f" * 40}, ACCEPTED),
    ],
    ids=[
        "no-run", "accept-failed", "never-ran", "no-accept-step", "plan-only",
        "later-attempt-failed", "later-attempt-running", "branch", "pr", "other-sha",
    ],
)  # fmt: skip
def test_a_release_that_staging_did_not_verify_is_refused(
    tmp_path: Path, record: dict | None, jobs: list | None
) -> None:
    remote, release = _issued(tmp_path)
    if record is not None:
        record = dict(record)
        run = _run_record(record.pop("sha", release["iac"]), **record)
        remote.actions([run], {"1": jobs})

    done = remote.verify(release)

    assert done.returncode != 0, done.stdout
    assert "staging has not verified" in done.stderr


@pytest.mark.parametrize(
    ("first", "second", "verified"),
    [
        (_staging(), _staging("failure", "skipped", at=2), False),
        (_staging("failure", "skipped"), _staging(at=2), True),
        (_staging(), _staging(accept="skipped", at=2), True),  # a later plan run changes nothing
        (_staging(), _staging("cancelled", None, at=2) | {"steps": []}, True),
    ],
    ids=["failed-later", "passed-later", "planned-later", "cancelled-while-queued"],
)
def test_the_latest_deployment_of_the_commit_decides_across_runs(
    tmp_path: Path, first: dict, second: dict, verified: bool
) -> None:
    remote, release = _issued(tmp_path)
    sha = release["iac"]
    runs = [_run_record(sha, run_id=2, event="workflow_dispatch"), _run_record(sha)]
    remote.actions(runs, {"1": [first], "2": [second]})

    done = remote.verify(release)

    assert (done.returncode == 0) is verified, done.stdout + done.stderr


def test_a_train_tag_that_was_made_again_with_other_digests_is_refused(tmp_path: Path) -> None:
    remote, release = _issued(tmp_path)
    remote.actions([_run_record(release["iac"])], {"1": ACCEPTED})
    forged = {**release, "apps": NEW_APPS}
    _git(remote.work, "fetch", "-q", "--tags", "origin")
    _git(remote.work, "tag", "-f", "-a", "-m", json.dumps(forged), "train-0.0.1", release["iac"])
    _git(remote.work, "push", "-q", "-f", "origin", "train-0.0.1")

    done = remote.verify(forged)

    assert done.returncode != 0, done.stdout
    assert "does not hold what the files at" in done.stderr and "for: canary" in done.stderr


def test_staging_refuses_a_train_that_holds_an_app_acceptance_does_not_test(tmp_path: Path) -> None:
    remote = Remote(tmp_path)
    remote.write("services/todo/compose.yaml", _compose(NEW_APPS["canary"]))
    added = remote.commit("add an app without accept")
    remote.issue(added, {**APPS, "todo": NEW_APPS["canary"]})

    done, _, _ = remote.run(_step("staging", "Check out the release train"), added)

    assert done.returncode != 0 and "does not test todo: no facts.yaml accept" in done.stderr
    assert "PASS: staging deploys" not in done.stdout

    for bad_accept in (False, None):
        invalid = {
            **FACTS,
            "apps": {**FACTS["apps"], "todo": {**FACTS["apps"]["todo"], "accept": bad_accept}},
        }
        remote.write("facts.yaml", yaml.safe_dump(invalid))
        bad_commit = remote.commit(f"invalid accept {bad_accept}")
        remote.issue(bad_commit, {**APPS, "todo": NEW_APPS["canary"]})
        done_bad, _, _ = remote.run(_step("staging", "Check out the release train"), bad_commit)
        assert done_bad.returncode != 0 and "does not test todo: no facts.yaml accept" in (
            done_bad.stderr
        )

    declared = {**FACTS, "apps": {**FACTS["apps"], "todo": {**FACTS["apps"]["todo"], "accept": {}}}}
    remote.write("facts.yaml", yaml.safe_dump(declared))
    ok = remote.commit("declare accept for todo")
    remote.issue(ok, {**APPS, "todo": NEW_APPS["canary"]})
    done_ok, _, _ = remote.run(_step("staging", "Check out the release train"), ok)
    assert done_ok.returncode == 0 and "PASS: staging deploys" in done_ok.stdout, done_ok.stderr


def test_a_release_can_add_and_remove_an_app(tmp_path: Path) -> None:
    remote = Remote(tmp_path)
    remote.write("services/todo/compose.yaml", _compose(NEW_APPS["canary"]))
    added = remote.commit("add an app")
    apps = {**APPS, "todo": NEW_APPS["canary"]}
    remote.issue(added, apps)
    remote.actions([_run_record(added)], {"1": ACCEPTED})

    done = remote.verify(remote.message("train-0.0.1"))
    assert done.returncode == 0, done.stderr

    (remote.work / "services" / "todo" / "compose.yaml").unlink()
    removed = remote.commit("remove it again")
    remote.issue(removed)
    remote.actions([_run_record(removed)], {"1": ACCEPTED})
    done = remote.verify(remote.message("train-0.0.2"))
    assert done.returncode == 0, done.stderr


def test_a_tag_without_a_manifest_after_0_2_15_is_refused(tmp_path: Path) -> None:
    remote = Remote(tmp_path)
    late = remote.old_train("train-0.2.16")

    done = remote.verify(late)

    assert done.returncode != 0 and "only trains up to train-0.2.15" in done.stderr, done.stdout


@pytest.mark.parametrize(
    ("change", "reason"),
    [
        ({"iac": "f" * 40}, "differs from the manifest of train-0.0.1 in: iac"),
        ({"apps": NEW_APPS}, "differs from the manifest of train-0.0.1 in: apps"),
        ({"train": "train-9.9.9"}, "there is no train train-9.9.9"),
        ({"train": "latest"}, "train must be train-X.Y.Z"),
    ],
    ids=["iac", "digest", "no-tag", "not-a-train"],
)
def test_a_release_that_is_not_its_train_is_refused(
    tmp_path: Path, change: dict, reason: str
) -> None:
    remote, release = _issued(tmp_path)
    remote.actions([_run_record(release["iac"])], {"1": ACCEPTED})

    done = remote.verify({**release, **change})

    assert done.returncode != 0 and reason in done.stderr, done.stdout + done.stderr


def test_the_release_pr_and_the_production_job_run_the_same_check() -> None:
    pr = _step("validate", "Refuse a release")
    production = _step("production", "Verify the release is a verified or applied train")

    assert pr["run"] == production["run"]
    assert pr["if"] == (
        "github.event_name == 'pull_request' && steps.changes.outputs.prod_pin_changed == 'true'"
    )
    assert production["if"] == "github.event_name == 'push' || inputs.action == 'apply'"
    names = [str(s.get("name", "")) for s in JOBS["production"]["steps"]]
    first_apply = next(i for i, n in enumerate(names) if n.startswith("Run stacks/"))
    assert names.index(production["name"]) < first_apply
    assert JOBS["validate"]["permissions"] == {"contents": "read", "actions": "read"}


@pytest.mark.parametrize("message", [None, "release notes"], ids=["lightweight", "annotated"])
def test_rollback_to_a_train_from_before_manifests(tmp_path: Path, message: str | None) -> None:
    remote = Remote(tmp_path)
    old = remote.old_train("train-0.2.14", message)
    remote.old_train("train-0.2.15")

    done = remote.verify(old)
    assert done.returncode == 0, done.stderr
    assert "train-0.2.14 returns to an applied release" in done.stdout

    altered = remote.verify({**old, "apps": NEW_APPS})
    assert altered.returncode != 0
    assert "holds no manifest" in altered.stderr


def test_a_tag_that_is_not_on_main_records_no_applied_release(tmp_path: Path) -> None:
    remote = Remote(tmp_path)
    forged = {"train": "train-0.2.3", "iac": remote.commit("base"), "apps": NEW_APPS}
    _git(remote.work, "checkout", "-q", "-b", "side")
    (remote.work / "production.json").write_text(json.dumps(forged), encoding="utf-8")
    _git(remote.work, "add", "-A")
    _git(remote.work, "commit", "-q", "-m", "never merged")
    _git(remote.work, "tag", "train-0.2.3")
    _git(remote.work, "push", "-q", "origin", "train-0.2.3")

    done = remote.verify(forged)

    assert done.returncode != 0 and "holds no manifest" in done.stderr, done.stdout


def test_an_applied_train_is_recorded_and_can_be_returned_to(tmp_path: Path) -> None:
    remote, release = _issued(tmp_path)
    merged = remote.commit("release", release)
    step = _step("production", "Record the applied release train")

    done, _, _ = remote.run(step, merged, release)
    assert done.returncode == 0, done.stderr
    assert _git(remote.origin, "rev-parse", "applied/train-0.0.1^{commit}") == merged

    again, _, _ = remote.run(step, remote.commit("main moves on"), release)
    assert again.returncode == 0, again.stderr
    assert _git(remote.origin, "rev-parse", "applied/train-0.0.1^{commit}") == merged

    # GitHub keeps runs for a limited time; the applied record does not expire.
    remote.actions()
    back = remote.verify(release)
    assert back.returncode == 0, back.stderr
    assert "train-0.0.1 returns to an applied release" in back.stdout


def _ancestors(job: str) -> set[str]:
    needs = JOBS[job].get("needs") or []
    return set(needs).union(*(_ancestors(n) for n in needs))


def _holds(condition: str, values: dict[str, str]) -> bool:
    text = " ".join(condition.split()).replace("!cancelled()", "True")
    text = text.replace("&&", " and ").replace("||", " or ")
    for name in sorted(values, key=len, reverse=True):
        text = text.replace(name, repr(values[name]))
    assert not re.search(r"\b(needs|github|inputs)\.", text), text
    return eval(text, {"__builtins__": {}})


def _simulate(
    event: str,
    *,
    red: bool = False,
    changed: bool = True,
    tag: str = "train-0.0.1",
    environment: str = "",
    action: str = "",
    ref: str = "refs/heads/main",
) -> set[str]:
    """The jobs that succeed, under GitHub's rule that without a status function every ancestor
    must have succeeded."""
    results = {"validate": "success"}
    values = {
        "github.ref": ref,
        "github.event_name": event,
        "inputs.environment": environment,
        "inputs.action": action,
        "needs.validate.result": "success",
        "needs.validate.outputs.nonprod_changed": str(changed).lower(),
        "needs.preview.outputs.manifest": "",
        "needs.train.outputs.tag": "",
    }
    for job in ("preview", "train", "staging"):
        condition = str(JOBS[job].get("if") or "")
        guarded = "cancelled()" in condition or "always()" in condition
        runs = guarded or all(results[a] == "success" for a in _ancestors(job))
        # An expression sees only the jobs that the job itself needs; any other reads as empty.
        direct = set(JOBS[job].get("needs") or [])
        visible = {
            name: value if not name.startswith("needs.") or name.split(".")[1] in direct else ""
            for name, value in values.items()
        }
        runs = runs and (not condition or _holds(condition, visible))
        results[job] = "success" if runs else "skipped"
        if runs and job == "preview":
            results[job] = "failure" if red else "success"
            values["needs.preview.outputs.manifest"] = "" if red else "{}"
        if runs and job == "train":
            values["needs.train.outputs.tag"] = tag
        values[f"needs.{job}.result"] = results[job]
    return {job for job, result in results.items() if result == "success"} - {"validate"}


ALL = {"preview", "train", "staging"}


@pytest.mark.parametrize(
    ("event", "options", "ran"),
    [
        ("push", {}, ALL),
        ("push", {"red": True}, set()),
        ("push", {"changed": False}, set()),
        ("push", {"tag": ""}, {"preview", "train"}),
        ("workflow_dispatch", {"environment": "preview"}, {"preview", "train"}),
        ("workflow_dispatch", {"environment": "preview", "red": True}, set()),
        ("workflow_dispatch", {"environment": "staging", "action": "apply"}, {"staging"}),
        ("workflow_dispatch", {"environment": "staging", "action": "plan-summary"}, {"staging"}),
        ("workflow_dispatch", {"environment": "staging", "ref": "refs/heads/x"}, set()),
        ("pull_request", {"ref": "refs/pull/1/merge"}, set()),
    ],
    ids=[
        "green",
        "red-preview",
        "nothing-deployable",
        "stale-run",
        "manual-preview",
        "manual-red-preview",
        "manual-apply",
        "manual-plan",
        "branch",
        "pull-request",
    ],
)
def test_staging_runs_only_behind_a_train(event: str, options: dict, ran: set) -> None:
    assert _simulate(event, **options) == ran


@pytest.mark.parametrize(
    ("event", "action", "accepts"),
    [("push", "", True), ("workflow_dispatch", "apply", True),
     ("workflow_dispatch", "plan-summary", False)],
)  # fmt: skip
def test_the_job_that_deploys_staging_accepts_it(event: str, action: str, accepts: bool) -> None:
    step = _step("staging", train.ACCEPT_STEP)
    names = [str(s.get("name", "")) for s in JOBS["staging"]["steps"]]

    assert step["name"] == train.ACCEPT_STEP and step["uses"] == "./.github/actions/accept"
    assert names.index(step["name"]) > names.index(_step("staging", "Run staging app")["name"])
    assert JOBS["staging"]["concurrency"]["cancel-in-progress"] is False
    assert _holds(step["if"], {"github.event_name": event, "inputs.action": action}) is accepts
    assert "staging-accept" not in JOBS


@pytest.mark.parametrize(
    ("event", "action", "stack", "records"),
    [
        ("push", "", "", True),
        ("workflow_dispatch", "apply", "stacks/30-apps/production", True),
        ("workflow_dispatch", "apply", "stacks/10-base", False),
        ("workflow_dispatch", "plan-summary", "stacks/30-apps/production", False),
    ],
)
def test_a_release_is_recorded_as_applied_by_push_and_by_dispatch(
    event: str, action: str, stack: str, records: bool
) -> None:
    condition = _step("production", "Record the applied release train")["if"]
    values = {"github.event_name": event, "inputs.action": action, "inputs.stack": stack}

    assert _holds(condition, values) is records


def test_only_the_job_that_runs_no_image_can_write_a_train() -> None:
    assert JOBS["preview"]["permissions"] == {"contents": "read"}
    assert JOBS["train"]["permissions"] == {"contents": "write"}
    assert JOBS["train"]["needs"] == ["preview"]
    assert "docker" not in json.dumps(JOBS["train"])
    assert "run_iac_stack" not in json.dumps(JOBS["train"])


@pytest.mark.parametrize(
    ("path", "previewed"),
    [
        ("services/canary/compose.yaml", True),
        ("modules/stack/main.tf", True),
        ("stacks/20-platform/main.tf", True),
        ("hosts/dokploy00/playbook.yml", True),
        ("scripts/runtime_guards.sh", True),
        ("facts.yaml", True),
        ("lib/ssot.py", True),
        (".github/actions/iac/train.py", True),
        ("production.json", False),
        (".github/workflows/iac.yml", False),
        ("docs/wiki/Requirements.md", False),
    ],
)
def test_a_push_that_changes_what_a_release_deploys_is_previewed(
    tmp_path: Path, path: str, previewed: bool
) -> None:
    _git(tmp_path, "init", "-q", "-b", "main")
    _git(tmp_path, "commit", "-q", "--allow-empty", "-m", "base")
    before = _git(tmp_path, "rev-parse", "HEAD")
    (tmp_path / path).parent.mkdir(parents=True, exist_ok=True)
    (tmp_path / path).write_text("x", encoding="utf-8")
    _git(tmp_path, "add", "-A")
    _git(tmp_path, "commit", "-q", "-m", "change")
    output = tmp_path / "output"

    done = subprocess.run(
        ["bash", "-c", _step("validate", "Detect stack changes")["run"]],
        cwd=tmp_path,
        env={
            "PATH": os.environ["PATH"],
            "HOME": str(tmp_path),
            "EVENT_NAME": "push",
            "BEFORE_SHA": before,
            "BASE_SHA": "",
            "GITHUB_OUTPUT": str(output),
        },
        capture_output=True,
        text=True,
    )

    assert done.returncode == 0, done.stderr
    assert f"nonprod_changed={str(previewed).lower()}" in output.read_text("utf-8").splitlines()
    if previewed:  # the workflow has to start for such a push at all
        assert any(fnmatch.fnmatch(path, p) for p in TRIGGERS["push"]["paths"]), path


@pytest.mark.parametrize(
    ("find", "replace", "target"),
    [
        ("    needs: [preview]\n", "    needs: [validate]\n", "workflows/iac.yml"),
        ("if: needs.preview.outputs.manifest != ''", "if: always()", "workflows/iac.yml"),
        (
            "read\n    environment: preview\n",
            "write\n    environment: preview\n",
            "workflows/iac.yml",
        ),
        ("TRAIN_NO_DIFF", "SAME", "actions/iac/train.py"),
    ],
    ids=["mints-without-preview", "mints-after-red", "preview-writes", "mints-without-a-change"],
)
def test_the_formal_reading_follows_the_job_that_mints(
    tmp_path: Path, find: str, replace: str, target: str
) -> None:
    shutil.copytree(ROOT / ".github", tmp_path / ".github")
    path = tmp_path / ".github" / target
    text = path.read_text(encoding="utf-8")
    assert find in text
    production = tmp_path / "production.json"

    def reading() -> bool:
        return extract_release_train_facts(tmp_path, production)["red_or_empty_preview_mints_train"]

    assert reading() is False
    path.write_text(text.replace(find, replace, 1), encoding="utf-8")
    assert reading() is True


def _pin_step() -> dict:
    workflow = yaml.safe_load((TRAIN_PY.parents[2] / "workflows" / "drift.yml").read_text("utf-8"))
    steps = workflow["jobs"]["drift_staging"]["steps"]
    (step,) = [s for s in steps if "staging-holds" in s.get("run", "")]
    return step


def test_the_drift_check_plans_what_staging_last_applied_with_mains_wrapper(tmp_path: Path) -> None:
    remote = Remote(tmp_path)
    remote.write(".github/actions/iac/run_iac_stack.sh", "old wrapper")
    remote.write(".github/actions/iac/approle_creds.py", "")
    applied = remote.commit("applied")
    remote.write(".github/actions/iac/run_iac_stack.sh", "main wrapper")
    tip = remote.commit("only planned, never applied")
    remote.actions(
        [
            _run_record(tip, event="workflow_dispatch", run_id=3),
            _run_record(tip, run_id=2),
            _run_record(applied, run_id=1),
        ],
        {
            "3": [_staging(accept="skipped", at=3)],  # a manual plan deploys nothing
            "2": [{**_staging(at=2), "conclusion": "skipped", "steps": []}],  # no train
            "1": [_staging("failure", "skipped", at=1)],  # applied in part: it wrote the state
        },
    )

    done, _, clone = remote.run(_pin_step(), tip)

    assert done.returncode == 0, done.stderr
    assert _git(clone, "rev-parse", "HEAD") == applied
    copy = tmp_path / f"temp-{remote.runs}" / "run_iac_stack.sh"
    assert copy.read_text("utf-8") == "main wrapper"


def test_a_later_rerun_of_an_older_run_is_what_staging_holds(tmp_path: Path) -> None:
    remote = Remote(tmp_path)
    remote.write(".github/actions/iac/run_iac_stack.sh", "")
    remote.write(".github/actions/iac/approle_creds.py", "")
    older = remote.commit("older")
    newer = remote.commit("newer")
    remote.actions(
        [_run_record(newer, run_id=2, updated=20), _run_record(older, run_id=1, updated=55)],
        {"2": [_staging(at=20)], "1": [_staging(at=50, attempt=2)]},
    )

    done, _, clone = remote.run(_pin_step(), newer)

    assert done.returncode == 0, done.stderr
    assert _git(clone, "rev-parse", "HEAD") == older


def test_a_drift_check_with_nothing_applied_fails(tmp_path: Path) -> None:
    remote = Remote(tmp_path)
    done, _, _ = remote.run(_pin_step(), _git(remote.work, "rev-parse", "HEAD"))
    assert done.returncode != 0
    assert "nothing to compare with" in done.stderr
