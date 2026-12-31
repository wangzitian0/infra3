#!/usr/bin/env python3
"""The release train: one manifest format, and the only code that issues or reads it (R-018, R-020).

A train is an annotated tag `train-X.Y.Z` on the commit that `preview` verified. Its message is the
manifest, in the shape of `production.json`: {"train", "iac", "apps"}.

  issue                  `train` job: mint the next train for the $MANIFEST that preview verified
  at <commit>            `staging` job: print the train that is issued for a commit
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
from pathlib import Path
from typing import NoReturn

TRAIN_RE = re.compile(r"train-(\d+)\.(\d+)\.(\d+)")
APPLIED = "applied/"  # applied/train-X.Y.Z: the release commit of a successful production apply
MAIN = "refs/remotes/origin/main"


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


def trains() -> list[str]:
    """Every train tag, oldest number first."""
    names = [n for n in git("tag", "--list", "train-*").split() if TRAIN_RE.fullmatch(n)]
    return sorted(names, key=lambda n: [int(part) for part in TRAIN_RE.fullmatch(n).groups()])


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
            number = [int(part) for part in TRAIN_RE.fullmatch(last).groups()]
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
            print(name)
            return
    fail(f"no release train is issued for {commit}; run `preview` on this commit first")


def staging_run(commit: str) -> str | None:
    """A run of iac.yml on main, for this commit, in which staging deployed and was accepted."""
    runs = api(f"actions/workflows/iac.yml/runs?branch=main&head_sha={commit}&per_page=100")
    for run in runs["workflow_runs"]:
        if (run["head_sha"], run["head_branch"]) != (commit, "main"):
            continue
        if run["event"] not in ("push", "workflow_dispatch"):
            continue
        jobs = api(f"actions/runs/{run['id']}/jobs?filter=all&per_page=100")["jobs"]
        passed = {job["name"] for job in jobs if job["conclusion"] == "success"}
        if {"staging", "staging-accept"} <= passed:
            return run["html_url"]
    return None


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
        # The old `production` job tagged each release after it had applied it.
        if not applied(name, release):
            fail(f"{name} holds no manifest, so only the release that it tagged can be used again")
        print(f"PASS: {name} returns to an applied release")
        return
    if manifest != release:
        differ = ", ".join(key for key in manifest if manifest[key] != release[key])
        fail(f"the release differs from the manifest of {name} in: {differ}")
    if applied(APPLIED + name, release):
        print(f"PASS: {name} returns to an applied release")
        return
    run = staging_run(release["iac"])
    if run is None:
        fail(
            f"staging has not verified {release['iac']}: no iac.yml run on main for it has both "
            "`staging` and `staging-accept` successful"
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
        "verify-release": verify_release,
        "record-applied": record_applied,
    }
    try:
        commands[command](*arguments)
    except (ApiError, ValueError) as error:
        fail(str(error))
