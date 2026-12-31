"""Regression tests for #339: preview derives bucket/secret names from lib/names.py."""

from __future__ import annotations

from pathlib import Path

from lib.names import encode

ROOT = Path(__file__).resolve().parents[1]


def test_issue339_preview_runner_uses_lib_names_encode() -> None:
    src = (ROOT / ".github" / "actions" / "iac" / "run_iac_stack.sh").read_text(encoding="utf-8")
    assert 'names_encode(app, "preview", ver, "s3_target").rsplit("/", 1)[1]' in src
    assert 'names_encode(app, "preview", ver, "secret_path:app")' in src
    assert 'names_encode("rustfs", "preview", rustfs_ver, "secret_path:app")' in src
    assert '"S3_BUCKET": f"{app}-preview"' not in src
    assert encode("canary", "preview", "v1.0.0", "s3_target").rsplit("/", 1)[1] == (
        "canary-todo-preview-v1-0-0"
    )
