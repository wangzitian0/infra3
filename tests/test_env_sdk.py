"""Vendored infra2-sdk contract: loaded when pinned, fail closed on tamper and drift."""

from __future__ import annotations

import hashlib
import json
import shutil
from pathlib import Path

from lib.repo_reading.env_sdk import PIN_PATH, load_sdk_contract
from lib.repo_reading.files import extract_glue_to_compose_ratio_facts

REPO_ROOT = Path(__file__).resolve().parents[1]


def test_repo_sdk_contract_is_pinned_and_loads() -> None:
    sdk, errs = load_sdk_contract(REPO_ROOT)
    assert errs == [] and sdk is not None
    pin = json.loads((REPO_ROOT / "production.json").read_text())
    assert sdk.tag == pin["apps"]["canary"]["version"]
    assert sdk.fields["DATABASE_URL"]["required"] is True
    assert sdk.fields["LLM_API_KEY"]["required_in"] == []  # optional feature, not required anywhere
    assert sdk.shared_sensitive["S3_SECRET_KEY"] is True


def test_sdk_contract_fails_closed_on_tamper_and_pin_drift(tmp_path: Path) -> None:
    shutil.copytree(REPO_ROOT / "services" / "canary", tmp_path / "services" / "canary")
    shutil.copy(REPO_ROOT / "production.json", tmp_path / "production.json")
    assert load_sdk_contract(tmp_path)[1] == []
    manifest = tmp_path / "services" / "canary" / "env.manifest.json"
    manifest.write_text(manifest.read_text() + "\n", encoding="utf-8")
    assert any("env.manifest.json does not match" in e for e in load_sdk_contract(tmp_path)[1])
    shutil.copy(REPO_ROOT / "services/canary/env.manifest.json", manifest)
    prod = json.loads((tmp_path / "production.json").read_text())
    prod["apps"]["canary"]["version"] = "v9.9.9"
    (tmp_path / "production.json").write_text(json.dumps(prod), encoding="utf-8")
    assert any("!= production.json" in e for e in load_sdk_contract(tmp_path)[1])
    (tmp_path / "services" / "canary" / "sdk.lock").unlink()
    assert "sdk.lock unreadable" in load_sdk_contract(tmp_path)[1][0]


def test_sensitivity_disagreement_and_malformed_files_are_errors(tmp_path: Path) -> None:
    shutil.copytree(REPO_ROOT / "services" / "canary", tmp_path / "services" / "canary")
    shutil.copy(REPO_ROOT / "production.json", tmp_path / "production.json")
    shared = tmp_path / "services" / "canary" / "sdk_shared_env.yaml"
    lock = tmp_path / "services" / "canary" / "sdk.lock"
    old = "- name: DATABASE_URL\n      sensitive: true"
    shared.write_text(
        shared.read_text().replace(old, old.replace("true", "false")), encoding="utf-8"
    )

    doc = json.loads(lock.read_text())
    doc["sha256"]["sdk_shared_env.yaml"] = hashlib.sha256(shared.read_bytes()).hexdigest()
    lock.write_text(json.dumps(doc), encoding="utf-8")
    assert "disagree on sensitivity" in load_sdk_contract(tmp_path)[1][0]


def test_relabelling_a_sensitive_name_needs_the_owner_locked_pin(tmp_path: Path) -> None:
    shutil.copytree(REPO_ROOT / "services" / "canary", tmp_path / "services" / "canary")
    shutil.copy(REPO_ROOT / "production.json", tmp_path / "production.json")
    (tmp_path / PIN_PATH).parent.mkdir(parents=True)
    shutil.copy(REPO_ROOT / PIN_PATH, tmp_path / PIN_PATH)
    assert load_sdk_contract(tmp_path)[1] == []
    # Both vendored files call DATABASE_URL public and sdk.lock is refreshed to match them.
    files = tmp_path / "services" / "canary"
    manifest = json.loads((files / "env.manifest.json").read_text(encoding="utf-8"))
    for field in manifest["fields"]:
        if field["env"] == "DATABASE_URL":
            field["sensitive"] = False
    (files / "env.manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
    old = "- name: DATABASE_URL\n      sensitive: true"
    shared = files / "sdk_shared_env.yaml"
    shared.write_text(shared.read_text().replace(old, old.replace("true", "false")), "utf-8")
    lock = json.loads((files / "sdk.lock").read_text(encoding="utf-8"))
    for name in lock["sha256"]:
        lock["sha256"][name] = hashlib.sha256((files / name).read_bytes()).hexdigest()
    (files / "sdk.lock").write_text(json.dumps(lock), encoding="utf-8")
    sdk, errs = load_sdk_contract(tmp_path)
    assert sdk is None
    assert errs == [
        f"{name} does not match the owner-locked {PIN_PATH}"
        for name in ("env.manifest.json", "sdk_shared_env.yaml")
    ]


def test_a_missing_pin_or_pinned_directory_is_an_error(tmp_path: Path) -> None:
    unpinned = tmp_path / "unpinned"
    shutil.copytree(REPO_ROOT / "services" / "canary", unpinned / "services" / "canary")
    shutil.copy(REPO_ROOT / "production.json", unpinned / "production.json")
    (unpinned / PIN_PATH).parent.mkdir(parents=True)
    assert load_sdk_contract(unpinned)[1] == [f"{PIN_PATH} unreadable: FileNotFoundError"]
    pinned_only = tmp_path / "pinned_only"
    (pinned_only / PIN_PATH).parent.mkdir(parents=True)
    shutil.copy(REPO_ROOT / PIN_PATH, pinned_only / PIN_PATH)
    assert load_sdk_contract(pinned_only)[1] == ["vendored SDK contract directory is missing"]


def test_deleted_vendored_sdk_dir_is_an_error_when_production_pins_canary(tmp_path: Path) -> None:
    assert load_sdk_contract(tmp_path) == (None, [])
    (tmp_path / "production.json").write_text('{"apps": {"canary": {}}}', encoding="utf-8")
    assert load_sdk_contract(tmp_path)[1] == ["vendored SDK contract directory is missing"]


def test_vendored_sdk_files_do_not_enlarge_the_glue_budget(tmp_path: Path) -> None:
    for app in ("a", "b"):
        (tmp_path / "services" / app).mkdir(parents=True)
        (tmp_path / "services" / app / "compose.yaml").write_text("x: 1\n" * 3, encoding="utf-8")
    shutil.copytree(REPO_ROOT / "services" / "canary", tmp_path / "services" / "canary")
    facts = extract_glue_to_compose_ratio_facts(tmp_path)
    own = sum(
        len(p.read_text(encoding="utf-8").splitlines())
        for app in ("a", "b", "canary")
        for p in (tmp_path / "services" / app).glob("*.yaml")
        if p.name != "sdk_shared_env.yaml"
    )
    assert facts["compose_lines"] == own  # sdk_shared_env.yaml is infra2-sdk's text, not ours
