from __future__ import annotations

import json
import os
import subprocess
from pathlib import Path

HOOK = Path(__file__).resolve().parents[1] / "scripts" / "runner_job_started_hook.sh"


def _run(env: dict[str, str], event_payload: dict | None = None, tmp_path: Path | None = None):
    full_env = {k: v for k, v in os.environ.items() if not k.startswith("GITHUB_")}
    full_env.update(env)
    if event_payload is not None and tmp_path is not None:
        ep = tmp_path / "event.json"
        ep.write_text(json.dumps(event_payload), encoding="utf-8")
        full_env["GITHUB_EVENT_PATH"] = str(ep)
    return subprocess.run(["bash", str(HOOK)], env=full_env, capture_output=True, text=True)


def test_allows_trusted_events(tmp_path: Path) -> None:
    for event in ("push", "schedule", "workflow_dispatch"):
        res = _run({"GITHUB_REPOSITORY": "wangzitian0/infra3", "GITHUB_EVENT_NAME": event})
        assert res.returncode == 0, res.stderr

    res = _run(
        {"GITHUB_REPOSITORY": "wangzitian0/infra3", "GITHUB_EVENT_NAME": "pull_request"},
        {"pull_request": {"head": {"repo": {"full_name": "wangzitian0/infra3"}}}},
        tmp_path,
    )
    assert res.returncode == 0, res.stderr


def test_rejects_untrusted_events_and_forks(tmp_path: Path) -> None:
    # Fork PR
    res = _run(
        {"GITHUB_REPOSITORY": "wangzitian0/infra3", "GITHUB_EVENT_NAME": "pull_request"},
        {"pull_request": {"head": {"repo": {"full_name": "attacker/infra3"}}}},
        tmp_path,
    )
    assert res.returncode != 0

    # Wrong repository
    res = _run({"GITHUB_REPOSITORY": "attacker/infra3", "GITHUB_EVENT_NAME": "push"})
    assert res.returncode != 0

    # Unsupported events
    for event in ("pull_request_target", "issue_comment", "workflow_run"):
        res = _run({"GITHUB_REPOSITORY": "wangzitian0/infra3", "GITHUB_EVENT_NAME": event})
        assert res.returncode != 0

    # Missing event file on PR
    res = _run({"GITHUB_REPOSITORY": "wangzitian0/infra3", "GITHUB_EVENT_NAME": "pull_request"})
    assert res.returncode != 0
