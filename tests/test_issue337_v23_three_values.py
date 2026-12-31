"""Tests for Issue #337: align rollback ceiling (10s), R-027 RAM (16 GB), and facts envs."""

from __future__ import annotations

from lib.ssot import FACTS_PATH, load_facts


def test_facts_envs_has_no_unread_version_keys() -> None:
    facts = load_facts(FACTS_PATH)
    for env_name, spec in (facts.get("envs") or {}).items():
        assert "version" not in spec, f"facts.yaml envs.{env_name} keeps unread 'version' key"
