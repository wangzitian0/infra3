from __future__ import annotations

import json
import subprocess
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "ansible_pull_run.sh"
FAKE_SHA = "a" * 40


def _git(repo: Path, *args: str) -> str:
    proc = subprocess.run(
        ["git", "-C", str(repo), *args],
        capture_output=True,
        text=True,
        check=True,
    )
    return proc.stdout.strip()


def test_follow_main_vs_pinned_hosts(tmp_path: Path) -> None:
    (tmp_path / "facts.yaml").write_text((ROOT / "facts.yaml").read_text(encoding="utf-8"))
    (tmp_path / "production.json").write_text(
        json.dumps({"train": "train-0.0.0", "iac": FAKE_SHA, "apps": {}}),
        encoding="utf-8",
    )

    dev = subprocess.run(
        [
            "bash",
            str(SCRIPT),
            "--resolve-only",
            "--source-dir",
            str(tmp_path),
            "--host",
            "ubuntu102",
        ],
        capture_output=True,
        text=True,
        check=True,
    )
    assert dev.stdout.strip() == "host=ubuntu102 ref=main playbook=hosts/ubuntu102/playbook.yml"

    prod = subprocess.run(
        ["bash", str(SCRIPT), "--resolve-only", "--source-dir", str(tmp_path), "--host", "prod00"],
        capture_output=True,
        text=True,
        check=True,
    )
    assert prod.stdout.strip() == f"host=prod00 ref={FAKE_SHA} playbook=hosts/prod00/playbook.yml"


def test_fails_closed_on_missing_branch_or_short_sha(tmp_path: Path) -> None:
    (tmp_path / "facts.yaml").write_text((ROOT / "facts.yaml").read_text(encoding="utf-8"))
    for bad_iac in ("", "main", "8b1d7e0"):
        (tmp_path / "production.json").write_text(
            json.dumps({"train": "train-0.0.0", "iac": bad_iac, "apps": {}}),
            encoding="utf-8",
        )
        res = subprocess.run(
            [
                "bash",
                str(SCRIPT),
                "--resolve-only",
                "--source-dir",
                str(tmp_path),
                "--host",
                "gateway00",
            ],
            capture_output=True,
            text=True,
        )
        assert res.returncode != 0
        assert "40-char hex commit SHA" in res.stderr

    (tmp_path / "production.json").write_text(
        json.dumps({"train": "train-0.0.0", "iac": FAKE_SHA, "apps": {}}),
        encoding="utf-8",
    )
    unknown = subprocess.run(
        ["bash", str(SCRIPT), "--resolve-only", "--source-dir", str(tmp_path), "--host", "ghost99"],
        capture_output=True,
        text=True,
    )
    assert unknown.returncode != 0


def test_rejects_follow_main_bypass_on_production_host(tmp_path: Path) -> None:
    facts = yaml.safe_load((ROOT / "facts.yaml").read_text(encoding="utf-8"))
    facts["machines"]["prod00"]["follow"] = "main"
    (tmp_path / "facts.yaml").write_text(yaml.safe_dump(facts), encoding="utf-8")
    (tmp_path / "production.json").write_text(
        json.dumps({"train": "train-0.0.0", "iac": FAKE_SHA, "apps": {}}),
        encoding="utf-8",
    )
    res = subprocess.run(
        ["bash", str(SCRIPT), "--resolve-only", "--source-dir", str(tmp_path), "--host", "prod00"],
        capture_output=True,
        text=True,
    )
    assert res.returncode != 0
    assert "not allowed to follow main" in res.stderr


def test_live_mode_reads_facts_from_pinned_iac_not_unapproved_main(tmp_path: Path) -> None:
    repo = tmp_path / "remote"
    repo.mkdir()
    _git(repo, "init", "-b", "main")
    _git(repo, "config", "user.email", "test@users.noreply.github.com")
    _git(repo, "config", "user.name", "Test")
    (repo / "lib").mkdir()
    (repo / "lib" / "__init__.py").write_text("", encoding="utf-8")
    (repo / "lib" / "ssot.py").write_text(
        (ROOT / "lib" / "ssot.py").read_text(encoding="utf-8"),
        encoding="utf-8",
    )
    (repo / "facts.yaml").write_text((ROOT / "facts.yaml").read_text(encoding="utf-8"))
    (repo / "production.json").write_text(
        json.dumps({"train": "train-0.0.0", "iac": FAKE_SHA, "apps": {}}),
        encoding="utf-8",
    )
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "base")
    pinned_sha = _git(repo, "rev-parse", "HEAD")

    # Pin production.json to pinned_sha AND tamper facts.yaml on unapproved main.
    facts = yaml.safe_load((repo / "facts.yaml").read_text(encoding="utf-8"))
    facts["machines"]["prod00"]["tier"] = "bot_sandbox"
    facts["machines"]["prod00"]["follow"] = "main"
    (repo / "facts.yaml").write_text(yaml.safe_dump(facts), encoding="utf-8")
    (repo / "production.json").write_text(
        json.dumps({"train": "train-0.0.1", "iac": pinned_sha, "apps": {}}),
        encoding="utf-8",
    )
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "unapproved main facts tamper")

    res_prod = subprocess.run(
        [
            "bash",
            str(SCRIPT),
            "--resolve-only",
            "--repo-url",
            repo.as_uri(),
            "--host",
            "prod00",
        ],
        capture_output=True,
        text=True,
        check=True,
    )
    assert res_prod.stdout.strip() == (
        f"host=prod00 ref={pinned_sha} playbook=hosts/prod00/playbook.yml"
    )

    res_bot = subprocess.run(
        [
            "bash",
            str(SCRIPT),
            "--resolve-only",
            "--repo-url",
            repo.as_uri(),
            "--host",
            "ubuntu102",
        ],
        capture_output=True,
        text=True,
        check=True,
    )
    assert res_bot.stdout.strip() == "host=ubuntu102 ref=main playbook=hosts/ubuntu102/playbook.yml"


def test_live_mode_execs_ansible_pull_with_required_r018_flags(tmp_path: Path) -> None:
    import os

    repo = tmp_path / "remote"
    repo.mkdir()
    _git(repo, "init", "-b", "main")
    _git(repo, "config", "user.email", "test@users.noreply.github.com")
    _git(repo, "config", "user.name", "Test")
    (repo / "lib").mkdir()
    (repo / "lib" / "__init__.py").write_text("", encoding="utf-8")
    (repo / "lib" / "ssot.py").write_text(
        (ROOT / "lib" / "ssot.py").read_text(encoding="utf-8"),
        encoding="utf-8",
    )
    (repo / "facts.yaml").write_text((ROOT / "facts.yaml").read_text(encoding="utf-8"))
    (repo / "production.json").write_text(
        json.dumps({"train": "train-0.0.0", "iac": FAKE_SHA, "apps": {}}),
        encoding="utf-8",
    )
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "base")
    pinned_sha = _git(repo, "rev-parse", "HEAD")
    (repo / "production.json").write_text(
        json.dumps({"train": "train-0.0.1", "iac": pinned_sha, "apps": {}}),
        encoding="utf-8",
    )
    _git(repo, "add", "production.json")
    _git(repo, "commit", "-m", "pin iac")

    fake_bin = tmp_path / "bin"
    fake_bin.mkdir()
    stub = fake_bin / "ansible-pull"
    stub.write_text("#!/usr/bin/env bash\nprintf '%s\\n' \"$@\"\n", encoding="utf-8")
    stub.chmod(0o755)
    env = {**os.environ, "PATH": f"{fake_bin}{os.pathsep}{os.environ['PATH']}"}
    res = subprocess.run(
        ["bash", str(SCRIPT), "--repo-url", repo.as_uri(), "--host", "prod00"],
        capture_output=True,
        text=True,
        env=env,
        check=True,
    )
    argv = res.stdout.splitlines()
    assert "--full" in argv and "--clean" in argv
    assert "-o" not in argv and "--only-if-changed" not in argv
    assert "--verify-commit" not in argv
    assert argv[argv.index("-C") + 1] == pinned_sha
    assert argv[-1] == "hosts/prod00/playbook.yml"
