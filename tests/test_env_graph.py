"""Env-var graph: B1 extraction and the Z3 binding of env edges (no clauses yet)."""

from __future__ import annotations

import json
from datetime import date, timedelta
from functools import partial
from pathlib import Path

import pytest
import z3

from formal.engine.paths import REPO_ROOT, load_facts
from formal.engine.registry import RepoIR
from formal.engine.verify import _reads, _split_env_facts, bind_ir_assertions
from formal.model.extractors.env_graph import (
    build_env_graph,
    extract_env_graph,
    extract_wf_secret_refs,
)
from formal.model.world import build_world

TODAY = date(2026, 12, 29)


def _write(root: Path, rel: str, text: str) -> None:
    (root / rel).parent.mkdir(parents=True, exist_ok=True)
    (root / rel).write_text(text, encoding="utf-8")


def _tree(tmp_path: Path, *, live: dict[str, list[str]], workflow: str) -> Path:
    _write(tmp_path, ".github/workflows/iac.yml", workflow)
    _write(
        tmp_path,
        "formal/pinned/live_env_keys.json",
        json.dumps(
            {
                "schema_version": 1,
                "observed_on": TODAY.isoformat(),
                "source": "unit-test",
                "github_environment_secrets": live,
            }
        ),
    )
    empty_contract = "schema_version: 1\nallow: []\naliases: []\n"
    _write(tmp_path, "formal/pinned/env_contract.yaml", empty_contract)
    return tmp_path


def _unsat_core(root: Path, clause: str = "i1") -> tuple[z3.CheckSatResult, list[str]]:
    ir = RepoIR(facts={}, priors={})
    extract_env_graph(ir, root)
    w = build_world("t_", facts=load_facts(), env_universe=(ir.env_boundaries, ir.env_vars))
    b = z3.Const("b", w.env.prod.domain(0))
    v = z3.Const("v", w.env.prod.domain(1))
    s = z3.Solver()
    for label, expr in bind_ir_assertions(w, ir):
        if label.startswith(("env_", "no_env_edges")):
            s.assert_and_track(expr, label)
    s.assert_and_track(z3.ForAll([b, v], z3.Implies(w.env.req(b, v), w.env.prod(b, v))), clause)
    return s.check(), [str(c) for c in s.unsat_core()]

def test_repo_graph_has_no_unprovided_required_variable() -> None:
    g = build_env_graph(REPO_ROOT, as_of=TODAY)
    assert g.errors == []
    assert {"B1.production", "B1.staging", "B1.watchdog"} <= g.boundaries
    missing = sorted(k for k in g.edges["env_req"] if k not in g.edges["env_prod"])
    assert missing == []
    assert ("DATABASE_URL",) in g.edges["env_sens"]  # sensitivity comes from the SDK manifest


def test_default_world_and_verify_world_share_the_env_sorts() -> None:
    ir = RepoIR(facts={}, priors={})
    extract_env_graph(ir, REPO_ROOT)
    w = build_world("ir_", facts=load_facts())
    assert (tuple(w.env.boundaries), tuple(w.env.vars)) == (ir.env_boundaries, ir.env_vars)


def test_unscoped_job_secret_is_named_by_the_unsat_core(tmp_path: Path) -> None:
    root = _tree(
        tmp_path,
        live={"staging": ["A"]},
        workflow=(
            "jobs:\n  ok:\n    environment: staging\n    env:\n      X: ${{ secrets.A }}\n"
            "  bad:\n    steps:\n      - run: echo ${{ secrets.LEAKED }}\n"
        ),
    )
    status, core = _unsat_core(root)
    assert status == z3.unsat
    assert any(c.startswith("env_req[B1.<repo_unscoped>|LEAKED]") for c in core)


def test_missing_and_orphan_secrets_only_in_the_right_environment(tmp_path: Path) -> None:
    root = _tree(
        tmp_path,
        live={"staging": ["A", "ORPHAN"], "production": ["B"]},
        workflow=(
            "jobs:\n  s:\n    environment: staging\n    env:\n      X: ${{ secrets.A }}\n"
            "      Y: ${{ secrets.B }}\n  p:\n    environment: production\n    env:\n"
            "      Z: ${{ secrets.B }}\n"
        ),
    )
    g = build_env_graph(root, as_of=TODAY)
    unprovided = sorted(k for k in g.edges["env_req"] if k not in g.edges["env_prod"])
    assert unprovided == [("B1.staging", "B")]  # B exists only in production
    assert ("B1.staging", "ORPHAN") not in g.edges["env_cons"]
    assert ("B1.staging", "ORPHAN") in g.edges["env_prod"]


def test_environment_without_live_reading_fails_closed(tmp_path: Path) -> None:
    root = _tree(
        tmp_path,
        live={"staging": []},
        workflow="jobs:\n  p:\n    environment: ghost\n    env:\n      X: ${{ secrets.A }}\n",
    )
    assert ("R-013", "V-M2-05", "live_env_keys:no_reading:ghost") in build_env_graph(root).errors


@pytest.mark.parametrize("bad", ["not json", "[]", '{"schema_version": 2}'])
def test_bad_live_keys_file_is_an_extraction_error(tmp_path: Path, bad: str) -> None:
    root = _tree(tmp_path, live={}, workflow="jobs: {}\n")
    _write(root, "formal/pinned/live_env_keys.json", bad)
    assert build_env_graph(root, as_of=TODAY).errors


def test_stale_live_reading_is_surfaced_and_empty_universe_binds(tmp_path: Path) -> None:
    root = _tree(tmp_path, live={"staging": []}, workflow="jobs:\n  s:\n    environment: staging\n")
    g = build_env_graph(root, as_of=date(2036, 1, 1))
    assert g.stale and g.errors == []
    ir = RepoIR(facts={}, priors={})
    extract_env_graph(ir, root)
    assert ir.env_boundaries and not ir.env_vars  # boundary only: the placeholder var must bind
    w = build_world("e_", facts=load_facts(), env_universe=(ir.env_boundaries, ir.env_vars))
    assert [lbl for lbl, _ in bind_ir_assertions(w, ir) if lbl == "no_env_edges"]


def test_broken_workflow_yaml_and_wrong_shapes_are_extraction_errors(tmp_path: Path) -> None:
    for text in ("jobs: [unclosed\n", "- not\n- a mapping\n", "jobs:\n  j: just a string\n"):
        root = _tree(tmp_path / str(abs(hash(text))), live={}, workflow=text)
        assert any(m.endswith("yaml_error") for _l, _g, m in build_env_graph(root).errors)


def test_secret_fallbacks_and_top_level_refs_are_seen(tmp_path: Path) -> None:
    from formal.model.extractors.env_workflow import extract_wf_secret_refs

    wf = tmp_path / ".github" / "workflows"
    wf.mkdir(parents=True)
    (wf / "a.yaml").write_text(
        "env:\n  X: ${{ secrets.TOP || '' }}\njobs:\n  j:\n    environment: e\n"
        "    env:\n      Y: ${{ secrets.JOB || '' }}\n",
        encoding="utf-8",
    )
    refs, fallbacks = extract_wf_secret_refs(wf)
    assert refs == {"<repo_unscoped>": {"TOP"}, "e": {"JOB"}}
    assert fallbacks == ["a.yaml:JOB", "a.yaml:TOP"]  # .yaml files and workflow-level keys count


def test_every_way_of_naming_a_secret_is_a_requirement(tmp_path: Path) -> None:
    root = _tree(
        tmp_path,
        live={"e": []},
        workflow=(
            "jobs:\n  j:\n    environment: e\n    env:\n"
            "      A: ${{ secrets['BRACKET'] }}\n      B: ${{ secrets.lower_name }}\n"
            "      C: ${{ SECRETS.Mixed_Case }}\n"
            "      D: ${{ format('{0}}}', secrets [ 'sp' ]) }}\n"
            "      E: ${{ contains('secrets.not_me', needs.x.outputs.secrets) }}\n"
            "      F: ${{ secrets['FB'] || '' }}\n      G: ${{ secrets.github_token }}\n"
        ),
    )
    g = build_env_graph(root, as_of=TODAY)
    assert g.errors == []
    assert sorted(k[1] for k in g.edges["env_req"]) == [
        "BRACKET",
        "FB",
        "LOWER_NAME",
        "MIXED_CASE",
        "SP",
    ]
    _refs, fallbacks = extract_wf_secret_refs(root / ".github" / "workflows")
    assert fallbacks == ["iac.yml:FB"]  # the `|| ''` ban covers the bracket form too


@pytest.mark.parametrize(
    "expr", ["toJSON(secrets)", "secrets[matrix.key]", "secrets.*", "secrets[format('A')]"]
)
def test_secret_that_cannot_be_named_is_an_error(tmp_path: Path, expr: str) -> None:
    wf = f"jobs:\n  j:\n    steps:\n      - run: echo ${{{{ {expr} }}}}\n"
    errs = build_env_graph(_tree(tmp_path, live={}, workflow=wf), as_of=TODAY).errors
    assert ("R-013", "V-M2-05", "workflow:iac.yml:unbound_secrets_reference") in errs


def test_stale_reading_leaves_the_gates_that_rest_on_it_unproved(tmp_path: Path) -> None:
    root = _tree(tmp_path, live={"staging": []}, workflow="jobs:\n  s:\n    environment: staging\n")
    gates = {("R-013", "V-M2-05"), ("R-015", "V-M2-01")}
    for day, pending in ((TODAY + timedelta(days=30), set()), (TODAY + timedelta(days=31), gates)):
        ir = RepoIR(facts={}, priors={})
        extract_env_graph(ir, root, as_of=day)
        assert set(ir.pending_gates) == pending
        assert not ir.pass_summaries and not ir.extraction_errors  # violations stay judgeable


@pytest.mark.proof
def test_stale_reading_cannot_produce_a_pass(monkeypatch: pytest.MonkeyPatch) -> None:
    from formal.engine.laws import load_laws, load_ratchet
    from formal.engine.verify import verify_repo

    later = partial(extract_env_graph, as_of=date(2036, 1, 1))
    monkeypatch.setattr("formal.model.modules_ir.extract_env_graph", later)
    vr = verify_repo(load_facts(), load_laws(), load_ratchet())
    assert vr.hard_errors == []
    rest_on_reading = ("R-013 [V-M2-05]", "R-015 [V-M2-01]")
    checks = (*vr.passed_checks, *vr.assumed_checks)
    assert not [c for c in checks if c.startswith(rest_on_reading)]
    assert any("live_env_keys" in c for c in vr.pending_findings if c.startswith("R-015"))


def test_env_facts_stay_out_of_unrelated_gates_unless_an_axiom_reads_them() -> None:
    facts = load_facts()
    ir = RepoIR(facts=facts, priors={})
    extract_env_graph(ir, REPO_ROOT)
    w = build_world("s_", facts=facts, env_universe=(ir.env_boundaries, ir.env_vars))

    core, env, names = _split_env_facts(w, ir, [])
    assert env and not any(_reads(expr, names) for _label, expr in core)
    assert [label for label, _ in core + env] == [label for label, _ in bind_ir_assertions(w, ir)]

    b = z3.Const("b", w.env.prod.domain(0))
    v = z3.Const("v", w.env.prod.domain(1))
    reads_env = ("ax_env", z3.ForAll([b, v], z3.Implies(w.env.req(b, v), w.env.prod(b, v))))
    core_all, env_none, _ = _split_env_facts(w, ir, [reads_env])
    assert env_none == [] and len(core_all) == len(core) + len(env)
