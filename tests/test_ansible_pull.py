from __future__ import annotations

import json
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "ansible_pull_run.sh"


def test_follow_main_vs_pinned_hosts(tmp_path: Path) -> None:
    (tmp_path / "facts.yaml").write_text((ROOT / "facts.yaml").read_text(encoding="utf-8"))
    (tmp_path / "production.json").write_text(
        json.dumps({"iac": "1111111", "hosts": "8b1d7e0", "apps": {}}),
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
    assert prod.stdout.strip() == "host=prod00 ref=8b1d7e0 playbook=hosts/prod00/playbook.yml"


def test_fails_closed_on_missing_version_or_unknown_host(tmp_path: Path) -> None:
    (tmp_path / "facts.yaml").write_text((ROOT / "facts.yaml").read_text(encoding="utf-8"))
    (tmp_path / "production.json").write_text(
        json.dumps({"iac": "1111111", "hosts": "", "apps": {}}),
        encoding="utf-8",
    )

    empty_ref = subprocess.run(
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
    assert empty_ref.returncode != 0

    unknown = subprocess.run(
        ["bash", str(SCRIPT), "--resolve-only", "--source-dir", str(tmp_path), "--host", "ghost99"],
        capture_output=True,
        text=True,
    )
    assert unknown.returncode != 0


def test_rejects_follow_main_bypass_on_production_host(tmp_path: Path) -> None:
    import yaml

    facts = yaml.safe_load((ROOT / "facts.yaml").read_text(encoding="utf-8"))
    facts["machines"]["prod00"]["follow"] = "main"
    (tmp_path / "facts.yaml").write_text(yaml.safe_dump(facts), encoding="utf-8")
    (tmp_path / "production.json").write_text(
        json.dumps({"iac": "1111111", "hosts": "8b1d7e0", "apps": {}}),
        encoding="utf-8",
    )
    res = subprocess.run(
        ["bash", str(SCRIPT), "--resolve-only", "--source-dir", str(tmp_path), "--host", "prod00"],
        capture_output=True,
        text=True,
    )
    assert res.returncode != 0
    assert "not allowed to follow main" in res.stderr
