"""Regression tests for #322: prune unused tagged images >72h and report post-prune disk use."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
GUARD_SH = ROOT / "scripts" / "runtime_guards.sh"
sys.path.insert(0, str(ROOT / "services" / "otlp"))
import alert_runner  # noqa: E402

_DOCKER_STUB = r"""#!/usr/bin/env python3
import json
import sys
from pathlib import Path

state_path = Path(__import__("os").environ["MOCK_DOCKER_STATE"])
log_path = Path(__import__("os").environ["MOCK_DOCKER_LOG"])
args = sys.argv[1:]
with log_path.open("a", encoding="utf-8") as fh:
    fh.write(" ".join(args) + "\n")

state = json.loads(state_path.read_text(encoding="utf-8"))
if args == ["info"]:
    sys.exit(0)
if args[:2] == ["ps", "-a"]:
    for c in state["containers"]:
        print(c["id"])
    sys.exit(0)
if args[:1] == ["ps"]:
    for c in state["containers"]:
        if c["state"] == "running":
            print(c["name"])
    sys.exit(0)
if args[:1] == ["inspect"]:
    for c in state["containers"]:
        print("false")
    sys.exit(0)
if args[:3] == ["image", "prune", "-a"] or (args[:2] == ["image", "prune"] and "--all" in args):
    prune_all = ("-a" in args) or ("--all" in args)
    until_h = None
    for i, tok in enumerate(args):
        if tok == "--filter" and i + 1 < len(args) and args[i + 1].startswith("until="):
            until_h = int(args[i + 1].removeprefix("until=").removesuffix("h"))
    referenced = {c["image"] for c in state["containers"]}
    kept = []
    for img in state["images"]:
        in_use = img["id"] in referenced
        old_enough = until_h is None or img["age_hours"] > until_h
        is_unused_match = (prune_all or not img["tagged"]) and (not in_use)
        if is_unused_match and old_enough:
            continue
        kept.append(img)
    state["images"] = kept
    state_path.write_text(json.dumps(state), encoding="utf-8")
    sys.exit(0)
if args[:2] == ["image", "prune"]:
    # Without -a/--all, Docker removes dangling (untagged) unused images only.
    referenced = {c["image"] for c in state["containers"]}
    state["images"] = [
        img for img in state["images"]
        if img["tagged"] or img["id"] in referenced
    ]
    state_path.write_text(json.dumps(state), encoding="utf-8")
    sys.exit(0)
sys.exit(0)
"""

_DF_STUB = r"""#!/usr/bin/env python3
import json
import os
import sys
from pathlib import Path

state = json.loads(Path(os.environ["MOCK_DOCKER_STATE"]).read_text(encoding="utf-8"))
used = state["base_used_pct"] + sum(img["size_pct"] for img in state["images"])
print("Filesystem 1024-blocks Used Available Capacity Mounted on")
print(f"/dev/sda1 100 {used} {max(0, 100 - used)} {used}% /")
"""


def _setup_stub_env(
    tmp_path: Path, base_used_pct: int, *, old_unused_size_pct: int = 20
) -> tuple[dict[str, str], Path, Path]:
    bin_dir = tmp_path / "bin"
    home_dir = tmp_path / "home"
    bin_dir.mkdir()
    home_dir.mkdir()
    state_path = tmp_path / "docker_state.json"
    log_path = tmp_path / "docker.log"
    state = {
        "base_used_pct": base_used_pct,
        "images": [
            {
                "id": "unused_tagged_96h",
                "tagged": True,
                "age_hours": 96,
                "size_pct": old_unused_size_pct,
            },
            {"id": "unused_tagged_12h", "tagged": True, "age_hours": 12, "size_pct": 5},
            {"id": "used_running_120h", "tagged": True, "age_hours": 120, "size_pct": 10},
            {"id": "used_stopped_restart_120h", "tagged": True, "age_hours": 120, "size_pct": 8},
        ],
        "containers": [
            {"id": "c-run", "name": "app-live", "state": "running", "image": "used_running_120h"},
            {
                "id": "c-stop",
                "name": "app-restart",
                "state": "exited",
                "image": "used_stopped_restart_120h",
            },
        ],
    }
    state_path.write_text(json.dumps(state), encoding="utf-8")
    for name, content in (
        ("docker", f"#!{sys.executable}\n" + _DOCKER_STUB.split("\n", 1)[1]),
        ("df", f"#!{sys.executable}\n" + _DF_STUB.split("\n", 1)[1]),
        ("python3", f'#!/bin/sh\nexec "{sys.executable}" "$@"\n'),
        ("podman", "#!/bin/sh\nexit 0\n"),
        ("journalctl", "#!/bin/sh\nexit 0\n"),
    ):
        p = bin_dir / name
        p.write_text(content, encoding="utf-8")
        p.chmod(0o755)
    env = {
        **os.environ,
        "HOME": str(home_dir),
        "XDG_CONFIG_HOME": str(home_dir / ".config"),
        "XDG_DATA_HOME": str(home_dir / ".local" / "share"),
        "XDG_RUNTIME_DIR": str(home_dir / ".run"),
        "MOCK_DOCKER_STATE": str(state_path),
        "MOCK_DOCKER_LOG": str(log_path),
        "PATH": f"{bin_dir}{os.pathsep}{os.environ.get('PATH', '/usr/bin:/bin')}",
    }
    return env, state_path, log_path


def test_issue322_prunes_old_unused_tagged_and_clears_disk_when_freed(tmp_path: Path) -> None:
    # Initial disk = 45 + (20 + 5 + 10 + 8) = 88% (>= 85%). After pruning 20%, disk = 68% (< 75%).
    env, state_path, log_path = _setup_stub_env(tmp_path, base_used_pct=45)
    snap_path = tmp_path / "snap.json"
    proc = subprocess.run(
        [
            "bash",
            str(GUARD_SH),
            "--check-storage",
            "--no-backup",
            "--host-name",
            "prod00",
            "--snapshot-out",
            str(snap_path),
        ],
        env=env,
        capture_output=True,
        text=True,
        check=False,
        timeout=15,
    )
    assert proc.returncode == 0, proc.stderr
    assert "STATUS=PRUNE pct=68 threshold=85" in proc.stdout
    assert "ALERT=DISK_OVER_THRESHOLD" not in proc.stderr

    log_txt = log_path.read_text(encoding="utf-8")
    assert "image prune -a -f --filter until=72h" in log_txt

    remaining = {img["id"] for img in json.loads(state_path.read_text(encoding="utf-8"))["images"]}
    assert remaining == {
        "unused_tagged_12h",
        "used_running_120h",
        "used_stopped_restart_120h",
    }

    snap = json.loads(snap_path.read_text(encoding="utf-8"))
    assert snap["disk_pct"] == 68
    thresholds = {"STORAGE_WARN_PCT": 75, "STORAGE_HALT_PCT": 85}
    faults = alert_runner.evaluate_host_faults(
        {"prod00": snap}, thresholds=thresholds, now_ts=snap["generated_at_unix"]
    )
    assert not any(f["id"] == "host:prod00:disk" for f in faults)


def test_issue322_reports_post_prune_disk_and_alerts_when_still_over_threshold(
    tmp_path: Path,
) -> None:
    # Initial disk = 63 + (10 + 5 + 10 + 8) = 96% -> prune 10% -> 86% (still >= 85%).
    env, state_path, _ = _setup_stub_env(tmp_path, base_used_pct=63, old_unused_size_pct=10)
    snap_path = tmp_path / "snap.json"
    proc = subprocess.run(
        [
            "bash",
            str(GUARD_SH),
            "--check-storage",
            "--no-backup",
            "--host-name",
            "prod00",
            "--snapshot-out",
            str(snap_path),
        ],
        env=env,
        capture_output=True,
        text=True,
        check=False,
        timeout=15,
    )
    assert proc.returncode == 0
    assert "STATUS=PRUNE pct=86 threshold=85" in proc.stdout
    assert "ALERT=DISK_OVER_THRESHOLD pct=86 threshold=85" in proc.stderr

    remaining = {img["id"] for img in json.loads(state_path.read_text(encoding="utf-8"))["images"]}
    assert remaining == {
        "unused_tagged_12h",
        "used_running_120h",
        "used_stopped_restart_120h",
    }

    snap = json.loads(snap_path.read_text(encoding="utf-8"))
    assert snap["disk_pct"] == 86
    thresholds = {"STORAGE_WARN_PCT": 75, "STORAGE_HALT_PCT": 85}
    faults = alert_runner.evaluate_host_faults(
        {"prod00": snap}, thresholds=thresholds, now_ts=snap["generated_at_unix"]
    )
    assert any(f["id"] == "host:prod00:disk" and f["severity"] == "P1" for f in faults)


def test_issue322_mock_pct_after_flag_overrides_post_prune_usage(tmp_path: Path) -> None:
    env, _, _ = _setup_stub_env(tmp_path, base_used_pct=45)
    proc = subprocess.run(
        [
            "bash",
            str(GUARD_SH),
            "--check-storage",
            "--mock-pct",
            "92",
            "--mock-pct-after",
            "87",
        ],
        env=env,
        capture_output=True,
        text=True,
        check=False,
        timeout=15,
    )
    assert proc.returncode == 0
    assert "STATUS=PRUNE pct=87 threshold=85" in proc.stdout
    assert "ALERT=DISK_OVER_THRESHOLD pct=87 threshold=85" in proc.stderr
