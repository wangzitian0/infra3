"""Regression tests for #283: modules.yaml facet prose drift and unbuilt issue citations."""

from __future__ import annotations

from pathlib import Path

from formal.engine.modules import load_modules
from formal.model.modules_ir import extract_facet_prose_drift
from lib.ssot import load_facts

ROOT = Path(__file__).resolve().parents[1]


def test_issue283_repo_modules_yaml_has_zero_facet_drift() -> None:
    mods = load_modules()
    facts = load_facts(ROOT / "facts.yaml")
    assert extract_facet_prose_drift(mods, facts, root=ROOT) == []


def test_issue283_detects_bare_ram_figure_without_ram_word() -> None:
    facts = {
        "machines": {
            "data00": {"ram_gb": 12},
            "dokploy00": {"ram_gb": 4},
        }
    }
    bad_mods = {
        "units": [
            {
                "id": "MOD-05.store",
                "facets": {
                    "compute": "data00 pinned 14 GB, balloon=false",
                },
            }
        ]
    }
    errs = extract_facet_prose_drift(bad_mods, facts)
    assert errs == ["ram_drift:MOD-05.store.facets.compute:data00=14!=12"]

    ok_swap_mods = {
        "units": [
            {
                "id": "MOD-04.ctrl",
                "facets": {
                    "compute": "dokploy00 4 GB + 2 GiB swap",
                },
            }
        ]
    }
    assert extract_facet_prose_drift(ok_swap_mods, facts) == []


def test_issue283_detects_unbuilt_mechanism_without_issue_ref(tmp_path: Path) -> None:
    # Populate empty operational dirs so unbuilt tokens are checked.
    for d in ("hosts", "stacks", "scripts", "services"):
        (tmp_path / d).mkdir()
    mods_missing = {
        "units": [
            {
                "id": "MOD-04.ctrl",
                "facets": {"storage": 'Single-node OpenBao storage "raft"'},
            }
        ]
    }
    errs = extract_facet_prose_drift(mods_missing, {"machines": {}}, root=tmp_path)
    assert errs == ['unbuilt_without_issue:MOD-04.ctrl.facets.storage:storage "raft"']

    mods_cited = {
        "units": [
            {
                "id": "MOD-04.ctrl",
                "facets": {"storage": 'Single-node OpenBao storage "raft" (#295)'},
            }
        ]
    }
    assert extract_facet_prose_drift(mods_cited, {"machines": {}}, root=tmp_path) == []
