#!/usr/bin/env python3
"""The release train: one manifest format, and the only code that issues or reads it (R-018, R-020).

A train is an annotated tag `train-X.Y.Z` on the commit that `preview` verified. Its message is the
manifest, in the shape of `production.json`: {"train", "iac", "apps"}. The apps and digests are what
the files of that commit state (`train_apps`), so the message alone is never trusted.

  issue                  `train` job: mint the next train for the $MANIFEST that preview verified
  at <commit>            `staging` job: print the train that is issued for a commit
  staging-holds          drift check: print the commit that staging was last applied from
  verify-release <file>  release PR and `production` job: refuse a release that is neither a train
                         that staging verified nor a release that was already applied
  record-applied <file>  `production` job: record that a release was applied
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
from collections.abc import Callable
from pathlib import Path
from typing import NoReturn

TRAIN_RE = re.compile(r"train-(\d+)\.(\d+)\.(\d+)")
APPLIED = "applied/"  # applied/train-X.Y.Z: the release commit of a successful production apply
MAIN = "refs/remotes/origin/main"
# The last train that the old `production` job tagged; every later one carries a manifest.
LAST_WITHOUT_MANIFEST = (0, 2, 15)
ACCEPT_STEP = "Accept the staging release through its public link"
APPLY_STEP = "Run staging app stacks"
ACCEPTED_APPS = frozenset({"canary"})  # what .github/actions/accept drives; a train holds no other


class ApiError(RuntimeError):
    pass


def fail(message: str) -> NoReturn:
    sys.exit(f"FAIL: {message}")


def check_manifest(doc: object) -> dict:
    """The manifest format. Anything else raises ValueError."""

    def matches(pattern: str | re.Pattern, value: object) -> bool:
        return isinstance(value, str) and re.fullmatch(pattern, value) is not None

    if not isinstance(doc, dict) or set(doc) != {"train", "iac", "apps"}:
        raise ValueError("a release holds exactly train, iac and apps")
    if not matches(TRAIN_RE, doc["train"]) or not matches(r"[0-9a-f]{40}", doc["iac"]):
        raise ValueError("train must be train-X.Y.Z and iac a 40-character commit SHA")
    apps = doc["apps"]
    if not isinstance(apps, dict) or not apps:
        raise ValueError("apps must name at least one app")
    for name, app in apps.items():
        if (
            not isinstance(app, dict)
            or set(app) != {"version", "images"}
            or not matches(r"v\d+\.\d+\.\d+", app["version"])
            or not isinstance(app["images"], dict)
            or not app["images"]
            or not all(matches(r"sha256:[0-9a-f]{64}", d) for d in app["images"].values())
        ):
            raise ValueError(f"app {name!r} needs a vX.Y.Z version and sha256 image digests")
    return doc


def app_image(compose: object, name: str) -> tuple[str, str, str]:
    """(repository, version, digest) that `services.app` of a compose document pins."""
    services = compose.get("services") if isinstance(compose, dict) else None
    service = services.get("app") if isinstance(services, dict) else None
    image = str(service.get("image") or "").strip() if isinstance(service, dict) else ""
    pinned = re.fullmatch(r"(.+):(v\d+\.\d+\.\d+)@(sha256:[0-9a-f]{64})", image)
    if not pinned:
        raise ValueError(f"services/{name}/compose.yaml services.app must pin :vX.Y.Z@sha256")
    return pinned.group(1), pinned.group(2), pinned.group(3)


def train_apps(read: Callable[[str], str | None]) -> dict:
    """The apps of a train, from the files of one commit (`read(path)`: text, or None).

    An app is in a train when it is released from a repository (facts.yaml `repo`), has a preview
    instance (a `staging` environment) and has a compose file.
    """
    import yaml  # only the callers that derive the apps need it

    apps = {}
    for name, spec in sorted(yaml.safe_load(read("facts.yaml") or "")["apps"].items()):
        if "repo" not in spec or "staging" not in (spec.get("envs") or []):
            continue
        text = read(f"services/{name}/compose.yaml")
        if text is None:
            continue
        _, version, digest = app_image(yaml.safe_load(text), name)
        apps[name] = {"version": version, "images": {"app": digest}}
    return apps


def read_release(path: str) -> dict:
    return check_manifest(json.loads(Path(path).read_text(encoding="utf-8")))


def git(*args: str) -> str:
    done = subprocess.run(["git", *args], check=True, capture_output=True, text=True)
    return done.stdout.strip()


def fetch() -> None:
    """The train tags, the applied records and main, as the remote has them now."""
    git(
        "fetch", "--quiet", "--force", "origin",
        f"+refs/heads/main:{MAIN}",
        "+refs/tags/train-*:refs/tags/train-*",
        f"+refs/tags/{APPLIED}*:refs/tags/{APPLIED}*",
    )  # fmt: skip


def commit_of(tag: str) -> str | None:
    done = subprocess.run(
        ["git", "rev-parse", "--verify", "--quiet", f"refs/tags/{tag}^{{commit}}"],
        capture_output=True,
        text=True,
    )
    return done.stdout.strip() or None


def is_ancestor(commit: str, of: str) -> bool:
    return subprocess.run(["git", "merge-base", "--is-ancestor", commit, of]).returncode == 0


def file_at(commit: str, path: str) -> str | None:
    done = subprocess.run(["git", "show", f"{commit}:{path}"], capture_output=True, text=True)
    return done.stdout if done.returncode == 0 else None


def number_of(train: str) -> tuple[int, ...]:
    return tuple(int(part) for part in TRAIN_RE.fullmatch(train).groups())


def trains() -> list[str]:
    """Every train tag, oldest number first."""
    names = [n for n in git("tag", "--list", "train-*").split() if TRAIN_RE.fullmatch(n)]
    return sorted(names, key=number_of)


def manifest_of(train: str) -> dict | None:
    """The manifest in a train tag; None for a tag made before trains carried one."""
    ref = f"refs/tags/{train}"
    if git("cat-file", "-t", ref) != "tag":
        return None
    try:
        doc = check_manifest(json.loads(git("for-each-ref", "--format=%(contents)", ref)))
    except ValueError:
        return None
    if doc["train"] != train or doc["iac"] != commit_of(train):
        fail(f"the manifest of {train} names another train or commit than its tag")
    return doc


def api(path: str, *fields: str) -> dict:
    """`gh api` on this repository; with fields it is a POST."""
    args = [part for field in fields for part in ("-f", field)]
    done = subprocess.run(
        ["gh", "api", f"repos/{os.environ['REPO']}/{path}", *args], capture_output=True, text=True
    )
    if done.returncode != 0:
        raise ApiError(done.stderr.strip())
    return json.loads(done.stdout)


def create_ref(tag: str, sha: str) -> bool:
    """Create a tag ref; False when the name is taken (the API never moves a ref this way)."""
    try:
        api("git/refs", f"ref=refs/tags/{tag}", f"sha={sha}")
    except ApiError as error:
        if "already exists" not in str(error):
            raise
        return False
    return True


def output(tag: str) -> None:
    if path := os.environ.get("GITHUB_OUTPUT"):
        with open(path, "a", encoding="utf-8") as file:
            file.write(f"tag={tag}\n")


def issue() -> None:
    candidate = json.loads(os.environ["MANIFEST"])
    head = os.environ["GITHUB_SHA"]
    if not isinstance(candidate, dict) or set(candidate) != {"iac", "apps"}:
        fail("preview hands over exactly iac and apps")
    if candidate["iac"] != head:
        fail(f"preview verified {candidate['iac']!r}, not the commit of this run ({head})")
    for _ in range(5):
        fetch()
        names = trains()
        number = [0, 0, 0]
        if names:
            last = names[-1]
            standing = manifest_of(last)
            if standing and (standing["iac"], standing["apps"]) == (head, candidate["apps"]):
                print(f"TRAIN_NO_DIFF: {last} already carries this manifest; no new train")
                output(last)
                return
            if head != commit_of(last) and is_ancestor(head, commit_of(last)):
                print(f"TRAIN_STALE: {last} is on a newer commit; no train for {head}")
                output("")
                return
            number = number_of(last)
        name = f"train-{number[0]}.{number[1]}.{number[2] + 1}"
        manifest = check_manifest({"train": name, **candidate})
        message = json.dumps(manifest, indent=2) + "\n"
        tag = api("git/tags", f"tag={name}", f"message={message}", f"object={head}", "type=commit")
        if create_ref(name, tag["sha"]):
            print(f"TRAIN_ISSUED: {name} on {head}\n{message}", end="")
            output(name)
            return
    fail("another run took every train number that this one tried")


def at(commit: str) -> None:
    fetch()
    for name in reversed(trains()):
        manifest = manifest_of(name)
        if manifest and manifest["iac"] == commit:
            if untested := sorted(set(manifest["apps"]) - ACCEPTED_APPS):
                fail(
                    f"staging acceptance does not test {', '.join(untested)}: {name} is not "
                    "deployed "
                    "until .github/actions/accept tests every app of a train"
                )
            print(name)
            return
    fail(f"no release train is issued for {commit}; run `preview` on this commit first")


def listed(path: str, key: str) -> list[dict]:
    """Every page of a list of the Actions API."""
    items: list[dict] = []
    for page in range(1, 100):
        got = api(f"{path}&per_page=100&page={page}")[key]
        items += got
        if len(got) < 100:
            return items
    raise ApiError(f"{path} does not end")


def staging_run(commit: str) -> str | None:
    """The run in which staging last deployed this commit, if that deployment was accepted.

    Only the latest execution of the `staging` job counts: a later one that failed, or has not
    finished, withdraws an earlier success.
    """
    latest: tuple[tuple[str, int], bool, str] | None = None
    path = f"actions/workflows/iac.yml/runs?branch=main&head_sha={commit}"
    for run in listed(path, "workflow_runs"):
        if (run["head_sha"], run["head_branch"]) != (commit, "main"):
            continue
        if run["event"] not in ("push", "workflow_dispatch"):
            continue
        jobs = listed(f"actions/runs/{run['id']}/jobs?filter=all", "jobs")
        for job in jobs:
            if job["name"] != "staging" or not job["steps"]:  # it never started
                continue
            steps = [s["conclusion"] for s in job["steps"] if s["name"] == ACCEPT_STEP]
            accepted = steps[0] if steps else None
            if job["conclusion"] == "success" and accepted == "skipped":  # a plan deploys nothing
                continue
            key = (job["started_at"], job["id"])
            passed = job["conclusion"] == "success" and accepted == "success"
            if latest is None or key > latest[0]:
                latest = (key, passed, run["html_url"])
    return latest[2] if latest and latest[1] else None


def staging_holds() -> None:
    """Print the commit of the newest `staging` job that applied, accepted or not: it wrote the
    state. A manual run that only planned deploys nothing and does not count.
    """
    latest: tuple[str, int, str] | None = None  # (started_at, job id, commit)
    for run in api("actions/workflows/iac.yml/runs?branch=main&per_page=100")["workflow_runs"]:
        if run["head_branch"] != "main" or run["event"] not in ("push", "workflow_dispatch"):
            continue
        # A run last touched before the newest apply found so far cannot hold a newer one.
        if latest and run["updated_at"] < latest[0]:
            continue
        for job in listed(f"actions/runs/{run['id']}/jobs?filter=all", "jobs"):
            if job["name"] != "staging":
                continue
            ran = {s["name"] for s in job["steps"] if s["conclusion"] in ("success", "failure")}
            if not any(name.startswith(APPLY_STEP) for name in ran):
                continue
            if run["event"] != "push" and ACCEPT_STEP not in ran:
                continue
            key = (job["started_at"], job["id"], run["head_sha"])
            latest = max(latest, key) if latest else key
    if latest is None:
        fail("none of the last 100 runs applied staging, so there is nothing to compare with")
    print(latest[2])


def applied(tag: str, release: dict) -> bool:
    """Whether `tag` sits on a commit of main whose production.json is this release."""
    commit = commit_of(tag)
    if commit is None or not is_ancestor(commit, MAIN):
        return False
    try:
        return json.loads(git("show", f"{commit}:production.json")) == release
    except (subprocess.CalledProcessError, ValueError):
        return False


def verify_release(path: str) -> None:
    release = read_release(path)
    name = release["train"]
    fetch()
    if name not in trains():
        fail(f"there is no train {name}; only `preview` issues trains")
    manifest = manifest_of(name)
    if manifest is None:
        if number_of(name) > LAST_WITHOUT_MANIFEST:
            fail(f"{name} holds no manifest, and only trains up to train-0.2.15 predate them")
        # The old `production` job tagged each release after it had applied it.
        if not applied(name, release):
            fail(f"{name} holds no manifest, so only the release that it tagged can be used again")
        print(f"PASS: {name} returns to an applied release")
        return
    if manifest != release:
        differ = ", ".join(key for key in manifest if manifest[key] != release[key])
        fail(f"the release differs from the manifest of {name} in: {differ}")
    pinned = train_apps(lambda file: file_at(release["iac"], file))
    if pinned != release["apps"]:
        names = sorted({*pinned, *release["apps"]})
        differ = ", ".join(n for n in names if pinned.get(n) != release["apps"].get(n))
        fail(f"{name} does not hold what the files at {release['iac']} pin, for: {differ}")
    if applied(APPLIED + name, release):
        print(f"PASS: {name} returns to an applied release")
        return
    run = staging_run(release["iac"])
    if run is None:
        fail(
            f"staging has not verified {release['iac']}: its latest staging deployment of that "
            "commit on main is missing, or did not pass acceptance"
        )
    print(f"PASS: {name} ({release['iac']}) was verified by staging in {run}")


def record_applied(path: str) -> None:
    name = APPLIED + read_release(path)["train"]
    sha = os.environ["GITHUB_SHA"]
    print(f"PASS: recorded {name} at {sha}" if create_ref(name, sha) else f"PASS: {name} exists")


if __name__ == "__main__":
    command, *arguments = sys.argv[1:]
    commands = {
        "issue": issue,
        "at": at,
        "staging-holds": staging_holds,
        "verify-release": verify_release,
        "record-applied": record_applied,
    }
    try:
        commands[command](*arguments)
    except (ApiError, ValueError) as error:
        fail(str(error))
