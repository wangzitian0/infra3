"""Regression tests for #339: preview derives bucket/secret names from lib/names.py."""

from __future__ import annotations

import shutil
from pathlib import Path

from formal.model.extractors.deploy_name_codec import extract_handbuilt_env_name_errors
from lib.names import encode

ROOT = Path(__file__).resolve().parents[1]


def test_issue339_repo_has_zero_handbuilt_env_names_in_deploy_scripts() -> None:
    assert extract_handbuilt_env_name_errors(ROOT) == []


def test_issue339_preview_runner_uses_lib_names_encode() -> None:
    src = (ROOT / ".github" / "actions" / "iac" / "run_iac_stack.sh").read_text(encoding="utf-8")
    assert 'names_encode(app, "preview", ver, "s3_target").rsplit("/", 1)[1]' in src
    assert 'names_encode(app, "preview", ver, "secret_path:app")' in src
    assert 'names_encode("rustfs", "preview", rustfs_ver, "secret_path:app")' in src
    assert '"S3_BUCKET": f"{app}-preview"' not in src
    assert encode("canary", "preview", "v1.0.0", "s3_target").rsplit("/", 1)[1] == (
        "canary-todo-preview-v1-0-0"
    )


def test_issue339_rejects_handbuilt_bucket_secret_and_host_names(tmp_path: Path) -> None:
    act = tmp_path / ".github" / "actions" / "iac"
    act.mkdir(parents=True)
    shutil.copy2(
        ROOT / ".github" / "actions" / "iac" / "run_iac_stack.sh",
        act / "run_iac_stack.sh",
    )
    # 1. Hand-built S3_BUCKET f-string
    p1 = act / "run_iac_stack.sh"
    src = p1.read_text(encoding="utf-8")
    p1.write_text(
        src.replace(
            'names_encode(app, "preview", ver, "s3_target").rsplit("/", 1)[1]',
            'f"{app}-preview"',
        ),
        encoding="utf-8",
    )
    errs1 = extract_handbuilt_env_name_errors(tmp_path)
    assert any("S3_BUCKET:handbuilt_env_name" in e for e in errs1)

    # 2. Hand-built SECRET_PATH and S3_HOST in a standalone Python deploy helper
    sc = tmp_path / "scripts"
    sc.mkdir()
    (sc / "bad_deploy.py").write_text(
        'env = {\n'
        '    "SECRET_PATH": f"{app}/staging/app",\n'
        '    "S3_HOST": f"s3-staging.in.{domain}",\n'
        '}\n',
        encoding="utf-8",
    )
    errs2 = extract_handbuilt_env_name_errors(tmp_path)
    assert any("bad_deploy.py:SECRET_PATH:handbuilt_env_name" in e for e in errs2)
    assert any("bad_deploy.py:S3_HOST:handbuilt_env_name" in e for e in errs2)

    # 3. Direct subscript / variable assignment + S3_ENDPOINT
    (sc / "bad_assign.py").write_text(
        'env["S3_BUCKET"] = f"{app}-preview"\n'
        'S3_ENDPOINT = f"http://s3-staging.in.{domain}:9000"\n',
        encoding="utf-8",
    )
    errs3 = extract_handbuilt_env_name_errors(tmp_path)
    assert any("bad_assign.py:S3_BUCKET:handbuilt_env_name" in e for e in errs3)
    assert any("bad_assign.py:S3_ENDPOINT:handbuilt_env_name" in e for e in errs3)

    # 4. Shell assignment of S3_ENDPOINT
    (sc / "bad_shell.sh").write_text(
        'S3_ENDPOINT="http://s3-staging.in.example:9000"\n',
        encoding="utf-8",
    )
    errs4 = extract_handbuilt_env_name_errors(tmp_path)
    assert any("bad_shell.sh:1:S3_ENDPOINT:handbuilt_env_name" in e for e in errs4)
