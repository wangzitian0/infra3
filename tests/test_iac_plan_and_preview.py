"""Behavioral tests for PR plan changeset guard (#79) and zero-secret compose preview (R-020)."""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import shutil
import subprocess
from pathlib import Path

import pytest
import yaml

from formal.model.extractors.release_train import extract_release_train_facts
from tests.pinned_copy import CANARY_IMAGE, pin_canary_to_production

ROOT = Path(__file__).resolve().parents[1]
WRAPPER = ROOT / ".github" / "actions" / "iac" / "run_iac_stack.sh"


@pytest.fixture(autouse=True)
def _state_key(monkeypatch: pytest.MonkeyPatch) -> None:
    # The change-set digest is keyed, so every call of the wrapper needs a key.
    monkeypatch.setenv("STATE_ENCRYPTION_KEY", "test-only-passphrase-0123456789")


def _write_plan(path: Path, resource_changes: list[dict]) -> Path:
    path.write_text(json.dumps({"resource_changes": resource_changes}), encoding="utf-8")
    return path


def test_plan_changeset_sha256_ignores_noop_and_detects_drift(tmp_path: Path) -> None:
    base_changes = [
        {"address": "cloudflare_dns_record.a", "change": {"actions": ["update"]}},
        {"address": "cloudflare_dns_record.noop", "change": {"actions": ["no-op"]}},
    ]
    p1 = _write_plan(tmp_path / "p1.json", base_changes)
    p2 = _write_plan(
        tmp_path / "p2.json",
        [*base_changes, {"address": "data.cloudflare_zone.z", "change": {"actions": ["read"]}}],
    )
    p3 = _write_plan(
        tmp_path / "p3.json",
        [
            *base_changes,
            {"address": "cloudflare_dns_record.extra", "change": {"actions": ["create"]}},
        ],
    )
    p4 = _write_plan(
        tmp_path / "p4.json",
        [
            *base_changes,
            {
                "address": "cloudflare_dns_record.imp",
                "change": {"actions": ["no-op"], "importing": {"id": "abc"}},
            },
        ],
    )

    def _hash(p: Path) -> str:
        return subprocess.run(
            ["bash", str(WRAPPER), "plan-changeset-sha256", str(p)],
            capture_output=True,
            text=True,
            check=True,
        ).stdout.strip()

    h1, h2, h4 = _hash(p1), _hash(p2), _hash(p4)
    assert len(h1) == 64
    assert h1 == h2
    assert h4 != h1

    ok = subprocess.run(
        ["bash", str(WRAPPER), "verify-pr-changeset", "stacks/10-base", str(p2)],
        env={**os.environ, "EXPECTED_CHANGESET_SHA256": h1},
        capture_output=True,
        text=True,
        check=False,
    )
    assert ok.returncode == 0
    assert "PASS: PR plan changeset verified" in ok.stdout

    drift = subprocess.run(
        ["bash", str(WRAPPER), "verify-pr-changeset", "stacks/10-base", str(p3)],
        env={**os.environ, "EXPECTED_CHANGESET_SHA256": h1},
        capture_output=True,
        text=True,
        check=False,
    )
    assert drift.returncode != 0
    assert "plan changeset drift detected" in drift.stderr


def _digest(path: Path, key: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["bash", str(WRAPPER), "plan-changeset-sha256", str(path)],
        env={**os.environ, "STATE_ENCRYPTION_KEY": key},
        capture_output=True,
        text=True,
        check=False,
    )


def test_plans_that_write_different_values_are_not_the_same_plan(tmp_path: Path) -> None:
    def plan(
        name: str, before: str, after: str, unknown: bool = False, before_extra: dict | None = None
    ) -> Path:
        change = {
            "actions": ["update"],
            "before": {"env": before, "name": "app", **(before_extra or {})},
            "after": {"env": after, "name": "app"},
            "after_unknown": {"id": unknown},
        }
        return _write_plan(tmp_path / name, [{"address": "dokploy_compose.a", "change": change}])

    key = "test-only-passphrase-0123456789"
    shown = _digest(plan("shown", "v1", "v2"), key).stdout.strip()
    assert shown == _digest(plan("again", "v1", "v2"), key).stdout.strip()
    for other in (
        plan("other-value", "v1", "v3"),
        plan("live-changed", "hand-edit", "v2"),
        plan("unknown", "v1", "v2", unknown=True),
    ):
        assert _digest(other, key).stdout.strip() != shown
    # What the service reports about itself is not something a release writes.
    status = {"compose_status": "done", "last_deployment_status": "done", "file_size": 1}
    reported = plan("reported", "v1", "v2", before_extra=status)
    assert _digest(reported, key).stdout.strip() == shown
    # A plan that jq cannot read is an error, not the digest of nothing.
    broken = tmp_path / "broken.json"
    broken.write_text("{", encoding="utf-8")
    assert _digest(broken, key).returncode != 0
    # A guess at the passphrase is not one plain HMAC away: the key is stretched first.
    empty = _digest(_write_plan(tmp_path / "none.json", []), key).stdout.strip()
    assert empty and empty != hmac.new(key.encode(), b"[]\n", hashlib.sha256).hexdigest()
    assert empty != hmac.new(key.encode(), b"[]\n", hashlib.sha512).hexdigest()
    # The published digest does not let a reader test a guessed value: it depends on the key.
    assert _digest(plan("keyed", "v1", "v2"), key[::-1]).stdout.strip() != shown

    for bad in ("", "short"):
        refused = _digest(plan("refused", "v1", "v2"), bad)
        assert refused.returncode != 0 and not refused.stdout.strip()


def test_verify_pr_changeset_via_gh_paginate_ignores_spoofed_comments(tmp_path: Path) -> None:
    p1 = _write_plan(
        tmp_path / "p.json",
        [{"address": "cloudflare_dns_record.a", "change": {"actions": ["update"]}}],
    )
    real_hash = subprocess.run(
        ["bash", str(WRAPPER), "plan-changeset-sha256", str(p1)],
        capture_output=True,
        text=True,
        check=True,
    ).stdout.strip()
    merge_sha, iac_sha, pr_head_sha, old_head_sha = "b" * 40, "c" * 40, "d" * 40, "e" * 40
    m_real = (
        f"- Plan changeset (`stacks/10-base` head=`{pr_head_sha}` iac=`{iac_sha}`): `{real_hash}`"
    )
    m_spoof = (
        f"- Plan changeset (`stacks/10-base` head=`{pr_head_sha}` iac=`{iac_sha}`): `{'0' * 64}`"
    )

    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    gh_stub = bin_dir / "gh"
    gh_stub.write_text(
        f"""#!/usr/bin/env python3
import json, os, sys
args = sys.argv[1:]
mode = os.environ.get("STUB_PR_MODE", "single")
if any("/commits/" in a and a.endswith("/pulls") for a in args):
    if mode == "none":
        print("[]")
    elif mode == "two":
        pr = {{
            "merged_at": "2026-12-26T00:00:00Z",
            "base": {{"ref": "main"}},
            "head": {{"sha": {pr_head_sha!r}}},
            "merge_commit_sha": {merge_sha!r},
        }}
        print(json.dumps([{{**pr, "number": 1}}, {{**pr, "number": 2}}]))
    else:
        head_sha = {old_head_sha!r} if mode == "stale_head" else {pr_head_sha!r}
        pr = {{
            "number": 99,
            "merged_at": "2026-12-26T00:00:00Z",
            "base": {{"ref": "main"}},
            "head": {{"sha": head_sha}},
            "merge_commit_sha": {merge_sha!r},
        }}
        print(json.dumps([pr]))
elif any("/pulls/99/files" in a for a in args):
    assert "--paginate" in args
    name = "README.md" if mode == "no_pin" else "production.json"
    print(json.dumps([{{"filename": name}}]))
elif any("/issues/99/comments" in a for a in args):
    assert "--paginate" in args
    bot = {{"login": "github-actions[bot]"}}
    before, after = "2026-12-25T23:00:00Z", "2026-12-26T01:00:00Z"
    edited = after if mode == "edited_after_merge" else before
    print(json.dumps([{{"user": bot, "updated_at": edited, "body": {m_real!r}}}]))
    other = {{"login": "attacker"}}
    print(json.dumps([{{"user": other, "updated_at": before, "body": {m_spoof!r}}}]))
    if mode == "posted_after_merge":
        print(json.dumps([{{"user": bot, "updated_at": after, "body": {m_spoof!r}}}]))
""",
        encoding="utf-8",
    )
    gh_stub.chmod(0o755)
    base_env = {
        **os.environ,
        "PATH": f"{bin_dir}:{os.environ['PATH']}",
        "GITHUB_TOKEN": "stub-token",
        "REPO": "wangzitian0/infra3",
        "GITHUB_COMMIT_SHA": merge_sha,
        "PLAN_BIND_SHA": iac_sha,
    }
    res = subprocess.run(
        ["bash", str(WRAPPER), "verify-pr-changeset", "stacks/10-base", str(p1)],
        env=base_env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert res.returncode == 0, res.stderr
    assert "PASS: PR plan changeset verified" in res.stdout

    # Pushing a second commit to the same PR changes head.sha and invalidates the old comment.
    stale_head = subprocess.run(
        ["bash", str(WRAPPER), "verify-pr-changeset", "stacks/10-base", str(p1)],
        env={**base_env, "STUB_PR_MODE": "stale_head"},
        capture_output=True,
        text=True,
        check=False,
    )
    assert stale_head.returncode != 0
    assert f"head={old_head_sha}" in stale_head.stderr

    # Only what was on the PR when the owner merged it counts.
    later = subprocess.run(
        ["bash", str(WRAPPER), "verify-pr-changeset", "stacks/10-base", str(p1)],
        env={**base_env, "STUB_PR_MODE": "posted_after_merge"},
        capture_output=True,
        text=True,
        check=False,
    )
    assert later.returncode == 0, later.stderr

    for bad_mode, reason in (
        ("edited_after_merge", "has no verified github-actions[bot] plan changeset marker"),
        ("no_pin", "does not change production.json"),
    ):
        bad = subprocess.run(
            ["bash", str(WRAPPER), "verify-pr-changeset", "stacks/10-base", str(p1)],
            env={**base_env, "STUB_PR_MODE": bad_mode},
            capture_output=True,
            text=True,
            check=False,
        )
        assert bad.returncode != 0
        assert reason in bad.stderr, bad.stderr

    for bad_mode in ("none", "two"):
        bad = subprocess.run(
            ["bash", str(WRAPPER), "verify-pr-changeset", "stacks/10-base", str(p1)],
            env={**base_env, "STUB_PR_MODE": bad_mode},
            capture_output=True,
            text=True,
            check=False,
        )
        assert bad.returncode != 0
        assert "expected exactly 1 merged PR" in bad.stderr

    tfcmt_text = (ROOT / ".github" / "actions" / "iac" / "tfcmt.yaml").read_text(encoding="utf-8")
    assert "<!--" not in tfcmt_text
    assert (
        "- Plan changeset (`{{.Vars.target}}` head=`{{.Vars.pr_head_sha}}` "
        "iac=`{{.Vars.bind_sha}}`): `{{.Vars.changeset_sha256}}`"
    ) in tfcmt_text


def test_preview_train_generates_zero_secret_compose_overrides_and_pinback(
    tmp_path: Path,
) -> None:
    prod_pin = json.loads((ROOT / "production.json").read_text(encoding="utf-8"))
    work_dir = tmp_path / "infra3-preview-42"
    # A tree whose compose carries what production pins: staging on main may run ahead of it.
    repo = tmp_path / "repo"
    shutil.copytree(ROOT / "services", repo / "services")
    shutil.copy2(ROOT / "production.json", repo / "production.json")
    shutil.copy2(ROOT / "facts.yaml", repo / "facts.yaml")
    pin_canary_to_production(repo)
    compose = repo / "services" / "canary" / "compose.yaml"
    base_env = {
        **os.environ,
        "REPO_ROOT": str(repo),
        "GITHUB_RUN_ID": "42",
        "PREVIEW_DRY_RUN": "1",
        "PREVIEW_WORK_DIR": str(work_dir),
    }
    pinned_text = compose.read_text(encoding="utf-8")
    ahead_ref = "infra2-canary-todo:v9.9.9@sha256:" + "b" * 64
    compose.write_text(re.sub(CANARY_IMAGE, ahead_ref, pinned_text), encoding="utf-8")
    ahead = subprocess.run(
        ["bash", str(WRAPPER), "preview-train"],
        env={**base_env, "PREVIEW_HEAD_SHA": prod_pin["iac"]},
        capture_output=True,
        text=True,
        check=True,
    )
    assert '"v9.9.9"' in ahead.stdout
    compose.write_text(pinned_text, encoding="utf-8")

    all_red = subprocess.run(
        ["bash", str(WRAPPER), "preview-train"],
        env={
            **base_env,
            "PREVIEW_HEAD_SHA": prod_pin["iac"],
            "PREVIEW_SIMULATED_FAIL_APPS": "canary",
            "PREVIEW_LAST_GREEN_JSON": json.dumps(prod_pin["apps"]),
        },
        capture_output=True,
        text=True,
        check=False,
    )
    assert all_red.returncode != 0
    assert "PREVIEW_ALL_APPS_RED_NO_TAG" in all_red.stderr

    fake_sha = "a" * 40
    pinback = subprocess.run(
        ["bash", str(WRAPPER), "preview-train"],
        env={
            **base_env,
            "PREVIEW_HEAD_SHA": fake_sha,
            "PREVIEW_SIMULATED_FAIL_APPS": "canary",
            "PREVIEW_LAST_GREEN_JSON": json.dumps(prod_pin["apps"]),
        },
        capture_output=True,
        text=True,
        check=True,
    )
    ready_line = next(x for x in pinback.stdout.splitlines() if x.startswith("PREVIEW_DRY_RUN "))
    payload = json.loads(ready_line.split("PREVIEW_DRY_RUN ", 1)[1])
    assert payload["pinned_back"] == ["canary"]
    assert payload["apps"]["canary"] == prod_pin["apps"]["canary"]
    assert payload["environment"] == "preview"

    rustfs_ov = work_dir / "rustfs.override.yaml"
    canary_ov = work_dir / "canary.override.yaml"
    assert rustfs_ov.is_file()
    assert canary_ov.is_file()
    assert (rustfs_ov.stat().st_mode & 0o777) == 0o600
    assert (canary_ov.stat().st_mode & 0o777) == 0o600

    rustfs_text = rustfs_ov.read_text(encoding="utf-8")
    assert "chmod 0444 /secrets/app.env" in rustfs_text
    assert "RUSTFS_ACCESS_KEY=" in rustfs_text
    assert "RUSTFS_SECRET_KEY=" in rustfs_text

    canary_text = canary_ov.read_text(encoding="utf-8")
    assert "chmod 0444 /secrets/app.env" in canary_text
    assert "S3_ACCESS_KEY=" in canary_text
    assert "S3_SECRET_KEY=" in canary_text
    assert "S3_ACCESS_KEY_ID" not in canary_text
    assert "dokploy-network" in canary_text
    assert "egress" in canary_text
    assert "preview-42" not in canary_text

    bad_green = {"canary": {"version": "v0.0.1", "images": {"app": "sha256:" + "0" * 64}}}
    bad = subprocess.run(
        ["bash", str(WRAPPER), "preview-train"],
        env={
            **base_env,
            "PREVIEW_HEAD_SHA": fake_sha,
            "PREVIEW_SIMULATED_FAIL_APPS": "canary",
            "PREVIEW_LAST_GREEN_JSON": json.dumps(bad_green),
        },
        capture_output=True,
        text=True,
        check=False,
    )
    assert bad.returncode != 0
    assert "no last_green >= prod_pin" in bad.stderr

    teardown = subprocess.run(
        ["bash", str(WRAPPER), "preview-teardown"],
        env=base_env,
        capture_output=True,
        text=True,
        check=True,
    )
    assert "PREVIEW_TEARDOWN_COMPLETE" in teardown.stdout
    assert not work_dir.exists()


# A recording `docker`. `images.json` maps a part of an image reference (`*`: any) to what that
# image holds: with an entry, /app/check.py and the stand-ins it names; `check.py` then prints
# `out` and exits `rc`.
_DOCKER_STUB = """#!/usr/bin/env python3
import json, os, sys
argv, state = sys.argv[1:], os.environ["DOCKER_CONFIG"]
with open(os.path.join(state, "calls.jsonl"), "a") as log:
    log.write(json.dumps({"argv": argv, "env": dict(os.environ)}) + "\\n")
images_path = os.path.join(state, "images.json")
images = json.load(open(images_path)) if os.path.exists(images_path) else {}
booted_path = os.path.join(state, "booted")
def held_by(ref):
    return next((held for part, held in images.items() if part in ref), images.get("*"))
if argv[0] == "run":
    ref = argv[argv.index("python") - 1]
    image = held_by(ref)
    if "-c" in argv:
        open(booted_path, "w").write(ref)
        print(image is not None)
    elif "fragment-env" in argv:
        print(image["env"], end="")
    else:
        net = argv[argv.index("fragment") + 2]  # after `fragment --network`
        services = {n: {"networks": ["standins"], **b} for n, b in image["services"].items()}
        doc = {"services": services, "networks": {"standins": {"name": net, "external": True}}}
        print(image.get("fragment") or json.dumps({**doc, **image.get("top", {})}))
elif argv[0] == "exec" and "check.py" in argv[-1]:
    image = held_by(open(booted_path).read())
    print(image["out"], end="")
    sys.exit(image["rc"])
sys.exit(1 if argv[:2] == ["network", "inspect"] else 0)
"""

# As `fragment-env` prints it: a value with quotes, a `$` and a line break.
_STANDIN_ENV = """export NOTIFY_URLS='mail=a
reminder=b'
export TESTKIT_LLM_ANSWER='{"headline": "$HOME it'\\''s"}'
"""


def _run_preview(
    tmp_path: Path, images: dict | None = None, repo: Path = ROOT
) -> tuple[subprocess.CompletedProcess, list]:
    """Run the wrapper against the recording `docker`; return the result and the calls."""
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    (bin_dir / "docker").write_text(_DOCKER_STUB, encoding="utf-8")
    (bin_dir / "docker").chmod(0o755)
    (tmp_path / "images.json").write_text(json.dumps(images or {}), encoding="utf-8")
    env = {
        "PATH": f"{bin_dir}:{os.environ['PATH']}",
        "REPO_ROOT": str(repo),
        "HOME": str(tmp_path),
        "DOCKER_CONFIG": str(tmp_path),  # one of the few variables the wrapper passes on
        "DOCKER_HOST": "unix:///nonexistent",  # a real docker could reach nothing
        "GITHUB_RUN_ID": "43",
        "PREVIEW_WORK_DIR": str(tmp_path / "infra3-preview-43"),
        "PREVIEW_HEAD_SHA": "a" * 40,
        "PREVIEW_MANIFEST_FILE": str(tmp_path / "train-candidate.json"),
    }
    res = subprocess.run(
        ["bash", str(WRAPPER), "preview-train"], env=env, capture_output=True, text=True
    )
    log = (tmp_path / "calls.jsonl").read_text(encoding="utf-8").splitlines()
    return res, [json.loads(line) for line in log]


def test_preview_train_runs_every_compose_project_as_preview_with_required_inputs(
    tmp_path: Path,
) -> None:
    """Run the wrapper against a recording `docker` and read what compose would have received.

    The production pin with no `check.py` keeps the health check, says so, and gets no stand-in.
    """
    repo = tmp_path / "repo"
    shutil.copytree(ROOT / "services", repo / "services")
    shutil.copy2(ROOT / "production.json", repo / "production.json")
    shutil.copy2(ROOT / "facts.yaml", repo / "facts.yaml")
    pin_canary_to_production(repo)
    res, all_calls = _run_preview(tmp_path, repo=repo)
    assert res.returncode == 0 and "PREVIEW_OK" in res.stdout, res.stdout + res.stderr
    pinned = json.loads((ROOT / "production.json").read_text(encoding="utf-8"))["apps"]
    assert _manifest(tmp_path) == {"iac": "a" * 40, "apps": pinned}
    assert "NOT CHECKED journey: the image has no check.py" in res.stdout.splitlines()
    assert not [c for c in all_calls if "infra2_sdk.testkit" in c["argv"]]
    calls = [c for c in all_calls if c["argv"][0] == "compose"]
    booted: set[str] = set()
    required_re = re.compile(r"(?<!\$)\$\{([A-Za-z_]\w*):?\?")
    for call in calls:
        argv, got = call["argv"], call["env"]
        assert got.get("ENVIRONMENT") == "preview", argv
        files = [Path(argv[i + 1]) for i, a in enumerate(argv) if a == "-f"]
        assert not [f for f in files if f.name.endswith(".standins.yaml")], argv
        base = next(f for f in files if f.name == "compose.yaml")
        required = set(required_re.findall(base.read_text(encoding="utf-8")))
        assert sorted(v for v in required if not got.get(v)) == [], (base.parent.name, argv)
        if "up" in argv:
            booted.add(base.parent.name)
    apps = json.loads((ROOT / "production.json").read_text(encoding="utf-8"))["apps"]
    assert booted == {"rustfs", *apps}


def _manifest(tmp_path: Path) -> dict | None:
    """What the run handed to the `train` job; None when it handed on nothing."""
    path = tmp_path / "train-candidate.json"
    return json.loads(path.read_text(encoding="utf-8")) if path.exists() else None


_PASSED = "PASS journey health\nPASS mail the reminder\n"


def _image(out: str = _PASSED, rc: int = 0, **more: object) -> dict:
    """An App image with `check.py`, as the recording `docker` answers for it."""
    services = {"otlp": {}, "llm": {"healthcheck": {}}}
    return {"services": services, "env": _STANDIN_ENV, "out": out, "rc": rc, **more}


def _repo_with_apps(tmp_path: Path, apps: list[str]) -> Path:
    """A tree whose repository states these apps, whatever production.json pins."""
    repo = tmp_path / "repo"
    shutil.copytree(ROOT / "services", repo / "services")
    shutil.copy2(ROOT / "production.json", repo / "production.json")
    pin_canary_to_production(repo)
    facts = {"apps": {a: {"repo": "x", "envs": ["staging"]} for a in apps}}
    (repo / "facts.yaml").write_text(json.dumps(facts), encoding="utf-8")
    return repo


def test_preview_takes_the_apps_of_a_train_from_the_repository(tmp_path: Path) -> None:
    """A new app is booted and has no rollback; an app that left the repository is left out."""
    repo = _repo_with_apps(tmp_path, ["canary", "todo"])
    shutil.copytree(repo / "services" / "canary", repo / "services" / "todo")
    pin = json.loads((repo / "production.json").read_text(encoding="utf-8"))
    pin["apps"]["gone"] = pin["apps"]["canary"]
    (repo / "production.json").write_text(json.dumps(pin), encoding="utf-8")
    env = {
        **os.environ,
        "REPO_ROOT": str(repo),
        "GITHUB_RUN_ID": "44",
        "PREVIEW_DRY_RUN": "1",
        "PREVIEW_HEAD_SHA": "a" * 40,
        "PREVIEW_WORK_DIR": str(tmp_path / "infra3-preview-44"),
    }
    command = ["bash", str(WRAPPER), "preview-train"]

    done = subprocess.run(command, env=env, capture_output=True, text=True, check=True)
    line = next(x for x in done.stdout.splitlines() if x.startswith("PREVIEW_DRY_RUN "))
    assert sorted(json.loads(line.split(" ", 1)[1])["apps"]) == ["canary", "todo"]

    env["PREVIEW_SIMULATED_FAIL_APPS"] = "todo"
    red = subprocess.run(command, env=env, capture_output=True, text=True, check=False)
    assert red.returncode != 0 and "no production pin" in red.stderr, red.stderr


@pytest.mark.parametrize(
    ("out", "rc", "passes"),
    [
        (_PASSED, 0, True),
        (_PASSED + "NOT CHECKED mail of trace 1: nowhere to read it\n", 0, False),
        ("PASS journey health\nFAIL journey summary: HTTP 502\n", 1, False),
        ("PASS journey health\nCANNOT TELL logs: HTTP 500\n", 3, False),
        ("", 0, False),
    ],
    ids=["pass", "not-checked", "fail", "cannot-tell", "silence"],
)
def test_preview_runs_the_journey_of_the_image_against_its_stand_ins(
    tmp_path: Path, out: str, rc: int, passes: bool
) -> None:
    res, calls = _run_preview(tmp_path, {"*": _image(out, rc)})
    assert (res.returncode == 0 and "PREVIEW_OK" in res.stdout) is passes, res.stdout + res.stderr
    assert (_manifest(tmp_path) is not None) is passes
    assert ("FAIL: journey: canary/preview" in res.stdout) is not passes

    network = "infra3-preview-43-canary-standins"
    argvs = [c["argv"] for c in calls]
    assert ["network", "create", "--internal", network] in argvs
    assert ["network", "rm", network] in argvs
    up = next(a for a in argvs if "up" in a and "infra3-preview-43-canary" in a)
    files = [Path(up[i + 1]) for i, a in enumerate(up) if a == "-f"]
    assert files[-1].name == "canary.standins.yaml"

    override = yaml.safe_load(files[1].read_text(encoding="utf-8"))["services"]
    for name in ("app", "worker", "reminders"):
        assert "standins" in override[name]["networks"], name
    assert override["app"]["depends_on"] == {
        "otlp": {"condition": "service_started"},
        "llm": {"condition": "service_healthy"},
    }

    # Run the writer of the env file as compose would, then source what it wrote. Compose reads
    # `$$` as `$` and fills in any other `$`, so none may be left alone.
    written = tmp_path / "app.env"
    script = override["vault-agent"]["entrypoint"][2]
    assert "$" not in script.replace("$$", "")
    script = script.replace("$$", "$")
    script = script.replace("/secrets/app.env", str(written))
    script = script.replace("/tmp/.token", str(tmp_path / "token"))
    subprocess.run(["sh", "-c", script.replace("exec tail -f /dev/null", "true")], check=True)
    names = ("NOTIFY_URLS", "TESTKIT_LLM_ANSWER", "APP_PUBLIC_URL", "AUTH_TOKEN_SECRET")
    read = f'. {written} && printf "%s\\0" ' + " ".join(f'"${name}"' for name in names)
    got = subprocess.run(["sh", "-c", read], capture_output=True, text=True, check=True)
    notify, answer, public_url, secret, _ = got.stdout.split("\0")
    assert notify == "mail=a\nreminder=b"
    assert answer == '{"headline": "$HOME it\'s"}'
    assert len(secret) >= 32

    check = next(a[-1] for a in argvs if a[0] == "exec" and "check.py" in a[-1])
    assert check.startswith(". /secrets/app.env && ")
    assert check.endswith(f"/app/check.py {public_url} --summary")


_BROKEN = _image("FAIL journey summary: HTTP 503\n", 1)


@pytest.mark.parametrize(
    ("candidate", "production", "reason"),
    [
        (_BROKEN, None, "FAIL: journey: canary/preview v9.9.9 (check.py exit 1)"),
        (_BROKEN, _image(), "FAIL: journey: canary/preview v9.9.9 (check.py exit 1)"),
        (None, _image(), "FAIL: journey: canary/preview v9.9.9 has no check.py"),
        (None, None, "FAIL: journey: canary/preview v9.9.9 has no check.py"),
    ],
    ids=["journey-fails", "journey-fails-production-passes", "journey-gone", "new-without-one"],
)
def test_preview_is_red_when_a_candidate_fails_though_production_boots_in_its_place(
    tmp_path: Path, candidate: dict | None, production: dict | None, reason: str
) -> None:
    repo = tmp_path / "repo"
    shutil.copytree(ROOT / "services", repo / "services")
    shutil.copy2(ROOT / "production.json", repo / "production.json")
    shutil.copy2(ROOT / "facts.yaml", repo / "facts.yaml")
    prod_version, _ = pin_canary_to_production(repo)
    compose = repo / "services" / "canary" / "compose.yaml"
    ahead = "infra2-canary-todo:v9.9.9@sha256:" + "b" * 64
    compose.write_text(re.sub(CANARY_IMAGE, ahead, compose.read_text("utf-8")), encoding="utf-8")
    images = {":v9.9.9@": candidate, f":{prod_version}@": production}

    res, calls = _run_preview(tmp_path, images, repo)

    said = res.stdout + res.stderr
    assert _manifest(tmp_path) is None and "PREVIEW_OK" not in res.stdout, said
    booted = {
        c["env"].get("SERVICE_VERSION")
        for c in calls
        if "up" in c["argv"] and "infra3-preview-43-canary" in c["argv"]
    }
    assert res.returncode != 0 and reason in res.stdout, said
    assert "preview candidate failed for canary" in res.stderr, said
    assert prod_version in booted, said


@pytest.mark.parametrize(
    ("standin", "top", "offending"),
    [
        ({"privileged": True}, {}, "key 'privileged'"),
        ({"ports": ["9000:9000"]}, {}, "key 'ports'"),
        ({"volumes": ["/var/run/docker.sock:/var/run/docker.sock"]}, {}, "docker.sock"),
        ({"volumes": ["secrets:/s"]}, {"volumes": {"secrets": {}}}, "volume 'secrets'"),
        ({"networks": ["standins", "egress"]}, {}, "key 'networks'"),
        ({}, {"include": ["/etc/compose.yaml"]}, "top-level key 'include'"),
        ({}, {"services": {"vault-agent": {"networks": ["standins"]}}}, "service 'vault-agent'"),
        ({}, {"services": {"sidecar": {"networks": ["standins"]}}}, "service 'sidecar'"),
    ],
    ids=[
        "privileged",
        "port",
        "host-mount",
        "app-secrets",
        "network",
        "include",
        "override",
        "unknown-name",
    ],
)
def test_preview_refuses_a_stand_in_file_that_asks_for_more_than_a_stand_in(
    tmp_path: Path, standin: dict, top: dict, offending: str
) -> None:
    image = _image(top=top)
    image["services"] = {"llm": standin}
    res, calls = _run_preview(tmp_path, {"*": image})

    assert res.returncode != 0, res.stdout + res.stderr
    assert "FAIL: refused the stand-ins of" in res.stderr and offending in res.stderr, res.stderr
    assert not [c for c in calls if "--internal" in c["argv"]]
    assert not [c for c in calls if "up" in c["argv"] and "infra3-preview-43-canary" in c["argv"]]


def test_preview_refuses_a_service_name_that_compose_would_read_as_the_apps(tmp_path: Path) -> None:
    fragment = (
        "services:\n  ? !!binary YXBw\n  : {networks: [standins]}\n"
        "networks:\n  standins: {name: infra3-preview-43-canary-standins, external: true}\n"
    )
    res, calls = _run_preview(tmp_path, {"*": _image(fragment=fragment)})

    assert res.returncode != 0 and "service b'app'" in res.stderr, res.stdout + res.stderr
    assert not [c for c in calls if "up" in c["argv"] and "infra3-preview-43-canary" in c["argv"]]


def test_preview_workflow_uses_zero_secrets_and_no_tunnel() -> None:
    rt = extract_release_train_facts(ROOT, ROOT / "production.json")
    assert rt["preview_workflow_present"] is True
    assert rt["dual_mode_triggers_all_envs"] is True
    assert rt["errors"] == []

    wf = yaml.safe_load((ROOT / ".github" / "workflows" / "iac.yml").read_text(encoding="utf-8"))
    preview_job = wf["jobs"]["preview"]
    preview_blob = json.dumps(preview_job)
    assert "secrets." not in preview_blob
    assert "cloudflared" not in preview_blob
    assert "opentofu" not in preview_blob
    assert "preview-train" in preview_blob
    assert "preview-teardown" in preview_blob

    validate_blob = json.dumps(wf["jobs"]["validate"])
    assert "preview-train" in validate_blob
    assert "preview-teardown" in validate_blob
    assert "pr-smoke-" in validate_blob
