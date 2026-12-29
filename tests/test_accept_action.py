"""The release acceptance step: what it runs, with which code and which credentials.

The step's own script runs under bash. The network, the clone and the Python interpreter are
stand-ins that record what reached them.
"""

from __future__ import annotations

import json
import os
import subprocess
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
ACTION = ROOT / ".github" / "actions" / "accept" / "action.yml"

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
    print(json.dumps({"version": os.environ["STUB_SERVED"]}))
"""
GIT = """#!/usr/bin/env bash
if [ "$1" = clone ]; then mkdir -p "${@: -1}/canary/todo"; exit 0; fi
exec /usr/bin/git "$@"
"""
PYTHON = """#!/usr/bin/env bash
if [ "$1" = -m ]; then
  out="$(dirname "$0")/../../../probe"
  env > "$out.env"; printf '%s\\n' "$@" > "$out.args"; cat marker > "$out.code"
  cat production.json > "$out.pins"
  exit 0
fi
cat > /dev/null
echo "app.example.test v2"
"""


def script() -> str:
    return yaml.safe_load(ACTION.read_text(encoding="utf-8"))["runs"]["steps"][-1]["run"]


def executable(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    path.chmod(0o755)


def git(repo: Path, *args: str) -> str:
    done = subprocess.run(
        ["git", "-C", str(repo), "-c", "user.name=t", "-c", "user.email=t", *args],
        capture_output=True, text=True, check=True,
    )
    return done.stdout.strip()


@pytest.fixture
def release(tmp_path: Path):
    """A repository whose production pin is one commit behind main."""
    repo = tmp_path / "repo"
    (repo / "lib" / "formal" / "probes").mkdir(parents=True)
    (repo / "lib" / "formal" / "probes" / "app_acceptance.py").write_text("", encoding="utf-8")
    names = {"shared": {"bao": {"internal_host": "bao.in.example.test"}}}
    (repo / "names.json").write_text(json.dumps(names), encoding="utf-8")
    (repo / "marker").write_text("pinned\n", encoding="utf-8")
    subprocess.run(["git", "init", "-q", str(repo)], check=True)
    git(repo, "add", "-A")
    git(repo, "commit", "-qm", "pinned")
    pins = {"iac": git(repo, "rev-parse", "HEAD"), "apps": {"canary": {"version": "v2"}}}
    (repo / "production.json").write_text(json.dumps(pins), encoding="utf-8")
    (repo / "marker").write_text("main\n", encoding="utf-8")
    git(repo, "add", "-A")
    git(repo, "commit", "-qm", "promote")

    executable(tmp_path / "bin" / "curl", CURL)
    executable(tmp_path / "bin" / "git", GIT)
    executable(tmp_path / "runner" / "accept_venv" / "bin" / "python", PYTHON)

    def run(environment: str, **extra: str) -> subprocess.CompletedProcess[str]:
        env = {
            "PATH": f"{tmp_path / 'bin'}:{os.environ['PATH']}",
            "HOME": str(tmp_path),
            "RUNNER_TEMP": str(tmp_path / "runner"),
            "STUB_LOG": str(tmp_path / "urls"),
            "STUB_SERVED": "v2",
            "ACCEPT_WAIT_SECONDS": "0",
            "ENVIRONMENT": environment,
            "CF_ACCESS_CLIENT_ID": "gate-id",
            "CF_ACCESS_CLIENT_SECRET": "gate-secret",
            "BAO_TOKEN": "",
            "BAO_ROLE_ID": "",
            "BAO_SECRET_ID": "",
            **extra,
        }
        return subprocess.run(
            ["bash", "--noprofile", "--norc", "-e", "-o", "pipefail", "-c", script()],
            cwd=repo, env=env, capture_output=True, text=True, timeout=60, check=False,
        )

    return tmp_path, run


def probe_env(tmp_path: Path) -> dict[str, str]:
    lines = (tmp_path / "probe.env").read_text(encoding="utf-8").splitlines()
    return dict(line.split("=", 1) for line in lines if "=" in line)


def test_staging_logs_in_with_the_approle_and_hands_the_probe_the_read_key_only(release) -> None:
    tmp_path, run = release
    done = run("staging", BAO_ROLE_ID="role", BAO_SECRET_ID="secret")
    assert done.returncode == 0, done.stderr
    assert (tmp_path / "probe.code").read_text(encoding="utf-8") == "main\n"
    args = (tmp_path / "probe.args").read_text(encoding="utf-8").split()
    assert args[:4] == ["-m", "lib.formal.probes.app_acceptance", "canary", "staging"]
    seen = probe_env(tmp_path)
    assert seen["SIGNOZ_API_KEY"] == "read-key"
    assert seen["CF_ACCESS_CLIENT_SECRET"] == "gate-secret"
    assert not [name for name in seen if name.startswith("BAO_")]
    assert "token-from-approle" not in seen.values()


def test_production_runs_the_pinned_code_with_the_pins_of_main(release) -> None:
    tmp_path, run = release
    done = run("production", BAO_TOKEN="root-token")
    assert done.returncode == 0, done.stderr
    assert (tmp_path / "probe.code").read_text(encoding="utf-8") == "pinned\n"
    pins = json.loads((tmp_path / "probe.pins").read_text(encoding="utf-8"))
    assert pins["apps"]["canary"]["version"] == "v2"
    assert "root-token" not in probe_env(tmp_path).values()
    assert "approle" not in (tmp_path / "urls").read_text(encoding="utf-8")


@pytest.mark.parametrize(
    ("extra", "reason"),
    [
        ({"STUB_NO_KEY": "1", "BAO_TOKEN": "t"}, "no monitoring read key"),
        ({"STUB_SERVED": "v1", "BAO_TOKEN": "t"}, "does not report v2"),
        ({}, "no OpenBao credential"),
    ],
)
def test_it_fails_before_the_probe_runs(release, extra: dict[str, str], reason: str) -> None:
    tmp_path, run = release
    done = run("staging", **extra)
    assert done.returncode != 0
    assert reason in done.stderr
    assert not (tmp_path / "probe.env").exists()
