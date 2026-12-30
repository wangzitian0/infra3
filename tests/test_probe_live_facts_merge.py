"""Tests for merge-preserving updates in scripts/probe_live_facts.py."""

from __future__ import annotations

import copy
import json
from pathlib import Path
from typing import Any

import pytest

from formal.engine.live import LiveFactsFile
from scripts import probe_live_facts as plf


def test_merge_preserves_non_github_keys_and_updates_probed_keys() -> None:
    existing: dict[str, Any] = {
        "schema_version": 1,
        "facts": {
            "worm_lock_enabled": {
                "value": True,
                "observed_on": "2026-12-20",
                "source": "Cloudflare R2 API: bucket lock policy",
            },
            "ts_rescue_ssh_least_priv": {
                "value": True,
                "observed_on": "2026-12-21",
                "source": "Tailscale ACL audit",
            },
            "ruleset_requires_codeowner": {
                "value": False,
                "observed_on": "2026-12-01",
                "source": "GitHub API: old rulesets",
            },
        },
    }
    snapshot = copy.deepcopy(existing)
    readings = {
        "ruleset_requires_codeowner": (True, "GitHub API: rulesets"),
        "gh_ruleset_requires_ci_and_iac_gate": (
            True,
            "GitHub API: rulesets required_status_checks (ci, iac_gate)",
        ),
    }

    merged = plf.merge_live_facts(existing, readings, "2026-12-30")

    # Input dict must not be mutated.
    assert existing == snapshot
    assert merged["schema_version"] == 1
    assert list(merged["facts"].keys()) == [
        "worm_lock_enabled",
        "ts_rescue_ssh_least_priv",
        "ruleset_requires_codeowner",
        "gh_ruleset_requires_ci_and_iac_gate",
    ]
    assert merged["facts"]["worm_lock_enabled"] == snapshot["facts"]["worm_lock_enabled"]
    assert (
        merged["facts"]["ts_rescue_ssh_least_priv"]
        == snapshot["facts"]["ts_rescue_ssh_least_priv"]
    )
    assert merged["facts"]["ruleset_requires_codeowner"] == {
        "value": True,
        "observed_on": "2026-12-30",
        "source": "GitHub API: rulesets",
    }
    assert merged["facts"]["gh_ruleset_requires_ci_and_iac_gate"] == {
        "value": True,
        "observed_on": "2026-12-30",
        "source": "GitHub API: rulesets required_status_checks (ci, iac_gate)",
    }
    LiveFactsFile.model_validate_json(json.dumps(merged), strict=True)


@pytest.mark.parametrize("existing_doc", [None, {}, {"schema_version": 1, "facts": "invalid"}])
def test_merge_initializes_from_empty_when_existing_missing_or_invalid(
    existing_doc: dict[str, Any] | None,
) -> None:
    readings = {
        "repo_secrets_hold_prod_creds": (
            False,
            "GitHub API: actions/secrets; any repository-level secret counts",
        )
    }

    merged = plf.merge_live_facts(existing_doc, readings, "2026-12-30")

    assert merged == {
        "schema_version": 1,
        "facts": {
            "repo_secrets_hold_prod_creds": {
                "value": False,
                "observed_on": "2026-12-30",
                "source": "GitHub API: actions/secrets; any repository-level secret counts",
            }
        },
    }
    LiveFactsFile.model_validate_json(json.dumps(merged), strict=True)


@pytest.mark.parametrize("raw_content", ["{not valid json", '["a", "list"]', '{"facts": []}'])
def test_corrupt_existing_live_facts_raises_without_clobbering(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, raw_content: str
) -> None:
    out_file = tmp_path / "live_facts.json"
    out_file.write_text(raw_content, "utf-8")
    monkeypatch.setattr(plf, "OUT", out_file)

    called_gh = False

    def fail_gh(_path: str) -> Any:
        nonlocal called_gh
        called_gh = True
        raise AssertionError("gh() should not be called when existing live_facts.json is corrupt")

    monkeypatch.setattr(plf, "gh", fail_gh)

    with pytest.raises(ValueError):
        plf.main(["--facts-only"])

    assert not called_gh
    assert out_file.read_text("utf-8") == raw_content


def test_load_existing_live_facts_returns_none_when_absent(tmp_path: Path) -> None:
    assert plf._load_existing_live_facts(tmp_path / "missing.json") is None


def test_main_facts_only_merges_with_existing_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    out_file = tmp_path / "live_facts.json"
    existing = {
        "schema_version": 1,
        "facts": {
            "worm_lock_enabled": {
                "value": True,
                "observed_on": "2026-12-20",
                "source": "Cloudflare R2 API: bucket lock policy",
            },
            "ruleset_requires_codeowner": {
                "value": False,
                "observed_on": "2026-12-01",
                "source": "GitHub API: stale",
            },
        },
    }
    out_file.write_text(json.dumps(existing, indent=2) + "\n", "utf-8")
    monkeypatch.setattr(plf, "OUT", out_file)

    def fake_gh(path: str) -> Any:
        if path.endswith("/rulesets"):
            return [{"id": 1}]
        if path.endswith("/rulesets/1"):
            return {
                "enforcement": "active",
                "conditions": {"ref_name": {"include": ["~DEFAULT_BRANCH"], "exclude": []}},
                "rules": [
                    {"type": "pull_request", "parameters": {"require_code_owner_review": True}},
                    {
                        "type": "required_status_checks",
                        "parameters": {
                            "required_status_checks": [
                                {"context": "ci"},
                                {"context": "iac_gate"},
                            ]
                        },
                    },
                ],
            }
        if path.endswith("/environments/production"):
            return {}
        if path.endswith("/environments/production/deployment-branch-policies"):
            return {"branch_policies": [{"type": "branch", "name": "main"}]}
        if path.endswith("/actions/secrets"):
            return {"total_count": 0}
        raise AssertionError(f"Unexpected gh path: {path}")

    monkeypatch.setattr(plf, "gh", fake_gh)

    assert plf.main(["--facts-only"]) == 0

    raw = out_file.read_text("utf-8")
    LiveFactsFile.model_validate_json(raw, strict=True)
    result = json.loads(raw)
    assert result["facts"]["worm_lock_enabled"] == existing["facts"]["worm_lock_enabled"]
    assert result["facts"]["ruleset_requires_codeowner"]["value"] is True
    assert result["facts"]["ruleset_requires_codeowner"]["source"] == "GitHub API: rulesets"
    assert result["facts"]["gh_prod_env_requires_owner_on_main"]["value"] is True
    assert result["facts"]["repo_secrets_hold_prod_creds"]["value"] is False
    assert result["facts"]["gh_ruleset_requires_ci_and_iac_gate"]["value"] is True
