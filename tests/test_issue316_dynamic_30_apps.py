"""Regression tests for #316: stacks/30-apps derives app_compose_files dynamically."""

from __future__ import annotations

import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def test_issue316_no_literal_app_compose_map_in_30_apps() -> None:
    proc = subprocess.run(
        [
            "git",
            "-C",
            str(ROOT),
            "grep",
            "-nE",
            r'^\s+(rustfs|canary)\s+= "services/',
            "stacks/30-apps",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 1
    assert proc.stdout == ""
