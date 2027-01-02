"""The release acceptance action: what it runs, with which code and which credentials.

The action's own scripts run under bash. uv, the network and Docker are stand-ins that record
what reached them, and the probe module is a small stand-in in a throwaway repository.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
ACTION = ROOT / ".github" / "actions" / "accept" / "action.yml"
TRAIN_PY = ROOT / ".github" / "actions" / "iac" / "train.py"

TRAIN = "train-1.2.3"
PINNED_DIGEST = "sha256:" + "a" * 64
MAIN_DIGEST = "sha256:" + "b" * 64
TODO_DIGEST = "sha256:" + "c" * 64

PROBE = """import json
from pathlib import Path


def released(app, env):
    if env != "production":
        return "v2.0.0"
    with open("production.json", encoding="utf-8") as file:
        return json.load(file)["apps"][app]["version"]


def slot_of(app, env):
    return ({"domain": f"{env}.{app}.example.test"},)


def gated(url):
    ungated = Path.home() / "ungated"
    return not (ungated.exists() and ungated.read_text() in url)
"""
CURL = """#!/usr/bin/env python3
import json, os, sys
url = next(a for a in sys.argv[1:] if a.startswith("https://"))
with open(os.environ["STUB_LOG"], "a") as log:
    log.write(url + "\\n")
if url.endswith("/v1/auth/approle/login"):
    print(json.dumps({"auth": {"client_token": "token-from-approle"}}))
elif "/v1/kv/data/ci/" in url:
    if os.environ.get("STUB_NO_KEY"):
        sys.exit(22)
    print(json.dumps({"data": {"data": {"signoz_api_key": "read-key"}}}))
else:
    digests = json.loads(os.environ.get("STUB_DIGESTS", "{}"))
    digest = next((v for k, v in digests.items() if k in url), os.environ["STUB_DIGEST"])
    served = {"version": "v2.0.0", "image_digest": digest}
    served["git_sha"] = "the-commit-in-the-image"
    served["release_id"] = os.environ.get("STUB_TRAIN", "")
    print(json.dumps(served))
"""
UV = """#!/usr/bin/env bash
echo "$@" >> "$HOME/uv.args"
"""
DOCKER = """#!/usr/bin/env bash
case "$1" in
  pull) echo "$3" >> "$HOME/images" ;;
  run)
    printf '%s\\n' "$@" > "$HOME/journey.args"
    printf '%s\\n' "$*" >> "$HOME/journeys.log"
    ;;
esac
"""
# The probe run is recorded; every other call goes to the real interpreter.
PYTHON = """#!/usr/bin/env bash
if [ "$1" = -m ]; then
  app="$3"
  env > "$HOME/probe.env"; printf '%s\\n' "$@" > "$HOME/probe.args"
  printf '%s\\n' "$app" >> "$HOME/probe.apps"
  cat marker > "$HOME/probe.code"; {python} "${{@: -1}}" "https://$app.example.test" --read-only
  if [ -f "$HOME/fail_app" ] && [ "$app" = "$(cat "$HOME/fail_app")" ]; then
    exit 1
  fi
  exit 0
fi
exec {python} "$@"
"""


def scripts() -> list[str]:
    steps = yaml.safe_load(ACTION.read_text(encoding="utf-8"))["runs"]["steps"]
    return [step["run"] for step in steps if "run" in step]


def write(path: Path, text: str, mode: int = 0o644) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    path.chmod(mode)


def git(repo: Path, *args: str) -> str:
    done = subprocess.run(
        ["git", "-C", str(repo), "-c", "user.name=t", "-c", "user.email=t", *args],
        capture_output=True,
        text=True,
        check=True,
    )
    return done.stdout.strip()


def commit(repo: Path, marker: str, domain: str, apps: dict[str, str], facts: dict) -> str:
    """One state of the repository: its own code marker, names, facts and staging images."""
    write(repo / "marker", f"{marker}\n")
    names = {"shared": {"bao": {"internal_host": f"bao.in.{domain}"}}}
    write(repo / "names.json", json.dumps(names))
    write(repo / "facts.yaml", yaml.safe_dump(facts))
    for name, digest in apps.items():
        image = f"registry.example.test/{name}:v2.0.0@{digest}"
        write(repo / "services" / name / "compose.yaml", f"services:\n  app:\n    image: {image}\n")
    git(repo, "add", "-A")
    git(repo, "commit", "-qm", marker)
    return git(repo, "rev-parse", "HEAD")


def repository(tmp_path: Path, probe: str, *, with_second_app: bool = False) -> tuple[Path, str]:
    """A repository whose production pin is one commit behind main, and that pin."""
    repo = tmp_path / "repo"
    for package in ("lib", "lib/formal", "lib/formal/probes"):
        write(repo / package / "__init__.py", "")
    write(repo / "lib" / "formal" / "probes" / "app_acceptance.py", probe)
    target_train = repo / ".github" / "actions" / "iac" / "train.py"
    target_train.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(TRAIN_PY, target_train)
    subprocess.run(["git", "init", "-q", str(repo)], check=True)
    # Pin deliberately omits `accept` in facts.yaml to verify rollback compatibility.
    pin_facts = {"apps": {"canary": {"repo": "sdk", "envs": ["staging", "production"]}}}
    pin = commit(repo, "pinned", "approved.test", {"canary": PINNED_DIGEST}, pin_facts)
    main_apps = {"canary": MAIN_DIGEST}
    main_facts = {
        "apps": {
            "canary": {"repo": "sdk", "envs": ["staging", "production"], "accept": {}},
        }
    }
    prod_apps = {"canary": {"version": "v2.0.0", "images": {"app": PINNED_DIGEST}}}
    if with_second_app:
        main_apps["todo"] = TODO_DIGEST
        main_facts["apps"]["todo"] = {"repo": "todo", "envs": ["staging"], "accept": {}}
        prod_apps["todo"] = {"version": "v2.0.0", "images": {"app": TODO_DIGEST}}
    write(repo / "production.json", json.dumps({"train": TRAIN, "iac": pin, "apps": prod_apps}))
    commit(repo, "main", "unapproved.test", main_apps, main_facts)
    return repo, pin


def run_step(tmp_path: Path, repo: Path, environment: str, **extra: str):
    write(tmp_path / "bin" / "curl", CURL, 0o755)
    write(tmp_path / "bin" / "uv", UV, 0o755)
    write(tmp_path / "bin" / "docker", DOCKER, 0o755)
    python = tmp_path / "runner" / "accept_venv" / "bin" / "python"
    write(python, PYTHON.format(python=sys.executable), 0o755)
    env = {
        "PATH": f"{tmp_path / 'bin'}:{os.environ['PATH']}",
        "HOME": str(tmp_path),
        "RUNNER_TEMP": str(tmp_path / "runner"),
        "STUB_LOG": str(tmp_path / "urls"),
        "STUB_DIGEST": MAIN_DIGEST,
        "ACCEPT_WAIT_SECONDS": "0",
        "ENVIRONMENT": environment,
        "CF_ACCESS_CLIENT_ID": "gate-id",
        "CF_ACCESS_CLIENT_SECRET": "gate-secret",
        "BAO_TOKEN": "",
        "BAO_ROLE_ID": "",
        "BAO_SECRET_ID": "",
        **extra,
    }
    for script in scripts():
        done = subprocess.run(
            ["bash", "--noprofile", "--norc", "-e", "-o", "pipefail", "-c", script],
            cwd=repo,
            env=env,
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )
        if done.returncode:
            break
    return done


def journey_run(tmp_path: Path) -> list[str]:
    """What the journey file handed to the probe asked of Docker."""
    return read(tmp_path, "journey.args").splitlines()


def installed_from(tmp_path: Path) -> str:
    """The project whose declared libraries the action installed."""
    return read(tmp_path, "uv.args").splitlines()[-1].split()[-1]


def read(tmp_path: Path, name: str) -> str:
    return (tmp_path / name).read_text(encoding="utf-8")


def probe_env(tmp_path: Path) -> dict[str, str]:
    lines = read(tmp_path, "probe.env").splitlines()
    return dict(line.split("=", 1) for line in lines if "=" in line)


def test_staging_logs_in_with_the_approle_and_hands_the_probe_the_read_key_only(tmp_path) -> None:
    repo, _ = repository(tmp_path, PROBE)
    done = run_step(tmp_path, repo, "staging", BAO_ROLE_ID="role", BAO_SECRET_ID="secret")
    assert done.returncode == 0, done.stderr
    assert read(tmp_path, "probe.code") == "main\n"
    assert installed_from(tmp_path) == f"{repo}[formal]"
    # The app's journey runs in its pinned image: no mount, and only the gate headers go in.
    assert journey_run(tmp_path) == [
        "run", "--rm", "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
        "--env", "JOURNEY_HEADERS", "--entrypoint", "python",
        f"registry.example.test/canary@{MAIN_DIGEST}", "/app/journey.py",
        "https://canary.example.test", "--read-only",
    ]  # fmt: skip
    args = read(tmp_path, "probe.args").split()
    assert args[:4] == ["-m", "lib.formal.probes.app_acceptance", "canary", "staging"]
    seen = probe_env(tmp_path)
    assert seen["SIGNOZ_API_KEY"] == "read-key"
    assert seen["CF_ACCESS_CLIENT_SECRET"] == "gate-secret"
    assert not [name for name in seen if name.startswith("BAO_")]
    assert "token-from-approle" not in seen.values()


def test_production_takes_code_host_and_image_from_what_was_approved(tmp_path) -> None:
    repo, _ = repository(tmp_path, PROBE)
    done = run_step(
        tmp_path, repo, "production", BAO_TOKEN="root-token",
        STUB_DIGEST=PINNED_DIGEST, STUB_TRAIN=TRAIN,
    )  # fmt: skip
    assert done.returncode == 0, done.stderr
    assert read(tmp_path, "probe.code") == "pinned\n"
    # Nothing of main is built or read while the job holds production access.
    assert installed_from(tmp_path) == f"{tmp_path / 'runner' / 'pinned'}[formal]"
    # main names another OpenBao host and another image; neither is used.
    assert f"registry.example.test/canary@{PINNED_DIGEST}" in journey_run(tmp_path)
    urls = read(tmp_path, "urls")
    assert "https://bao.approved.test/v1/kv/data/ci/production/monitoring" in urls
    assert "unapproved" not in urls
    assert "approle" not in urls
    assert "root-token" not in probe_env(tmp_path).values()


@pytest.mark.parametrize("fail_app", ["", "canary", "todo"])
def test_staging_runs_every_app_of_the_release_and_fails_if_any_fails(tmp_path, fail_app) -> None:
    repo, _ = repository(tmp_path, PROBE, with_second_app=True)
    if fail_app:
        write(tmp_path / "fail_app", fail_app)
    digests = json.dumps({"canary": MAIN_DIGEST, "todo": TODO_DIGEST})
    done = run_step(
        tmp_path, repo, "staging", BAO_ROLE_ID="role", BAO_SECRET_ID="secret",
        STUB_DIGESTS=digests,
    )  # fmt: skip
    assert read(tmp_path, "probe.apps").splitlines() == ["canary", "todo"]
    journeys = read(tmp_path, "journeys.log")
    assert f"registry.example.test/canary@{MAIN_DIGEST}" in journeys
    assert f"registry.example.test/todo@{TODO_DIGEST}" in journeys
    assert (done.returncode == 0) == (fail_app == "")


def test_partial_release_enumeration_failure_exits_nonzero_with_zero_probes(tmp_path) -> None:
    repo, _ = repository(tmp_path, PROBE, with_second_app=True)
    # production.json pins canary + todo, while pinned commit lacks services/todo/compose.yaml.
    done = run_step(tmp_path, repo, "production", BAO_TOKEN="t", STUB_TRAIN=TRAIN)
    assert done.returncode != 0
    assert "cannot read the release of production" in done.stderr
    assert not (tmp_path / "probe.apps").exists()
    assert not (tmp_path / "urls").exists()


@pytest.mark.parametrize(
    ("environment", "extra", "reason"),
    [
        (
            "staging",
            {"STUB_NO_KEY": "1", "BAO_TOKEN": "t"},
            "cannot tell: no monitoring read key",
        ),
        ("staging", {"STUB_DIGEST": "sha256:old", "BAO_TOKEN": "t"}, "does not serve v2.0.0"),
        (
            "production",
            {"STUB_DIGEST": PINNED_DIGEST, "STUB_TRAIN": "train-1.2.2", "BAO_TOKEN": "t"},
            "does not serve v2.0.0",
        ),
        ("staging", {}, "no OpenBao credential"),
    ],
)
def test_it_fails_before_the_probe_runs(tmp_path, environment, extra, reason) -> None:
    repo, _ = repository(tmp_path, PROBE)
    done = run_step(tmp_path, repo, environment, **extra)
    assert done.returncode != 0
    assert reason in done.stderr
    assert not (tmp_path / "probe.env").exists()


def test_health_is_verified_before_reading_the_monitoring_key(tmp_path) -> None:
    repo, _ = repository(tmp_path, PROBE)

    bad_dir = tmp_path / "bad_health"
    bad_dir.mkdir()
    done_bad = run_step(
        bad_dir, repo, "production", BAO_TOKEN="t",
        STUB_NO_KEY="1", STUB_DIGEST="sha256:old", STUB_TRAIN=TRAIN,
    )  # fmt: skip
    assert done_bad.returncode != 0
    assert "does not serve" in done_bad.stderr
    assert "/v1/kv/data/ci/" not in read(bad_dir, "urls")

    ok_dir = tmp_path / "ok_health"
    ok_dir.mkdir()
    done_ok = run_step(
        ok_dir, repo, "production", BAO_TOKEN="t",
        STUB_NO_KEY="1", STUB_DIGEST=PINNED_DIGEST, STUB_TRAIN=TRAIN,
    )  # fmt: skip
    assert done_ok.returncode != 0
    served = f"https://production.canary.example.test serves v2.0.0 {PINNED_DIGEST} {TRAIN}"
    assert f"PASS: {served}" in done_ok.stdout
    assert "cannot tell: no monitoring read key at kv/ci/production/monitoring" in done_ok.stderr
    assert not (ok_dir / "probe.env").exists()


@pytest.mark.parametrize("host", ["bao.", "staging.canary."])
def test_nothing_secret_goes_to_a_host_without_the_access_gate(tmp_path, host) -> None:
    repo, _ = repository(tmp_path, PROBE)
    write(tmp_path / "ungated", host)
    done = run_step(tmp_path, repo, "staging", BAO_ROLE_ID="role", BAO_SECRET_ID="secret")
    assert done.returncode != 0
    assert "no Access gate answers" in done.stderr
    assert not (tmp_path / "urls").exists()


def test_a_pin_without_the_public_probe_fails_with_the_reason(tmp_path) -> None:
    repo, pin = repository(tmp_path, "")
    done = run_step(tmp_path, repo, "production", BAO_TOKEN="t")
    assert done.returncode != 0
    assert f"the probe of {pin} cannot accept through the public link" in done.stderr
    assert not (tmp_path / "urls").exists()
