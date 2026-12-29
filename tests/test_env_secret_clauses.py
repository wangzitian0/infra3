"""I1 (required is provided, which also covers I4) and I3 (sensitive is never plain) in Z3."""

from __future__ import annotations

import json
import shutil
from datetime import date
from pathlib import Path

import z3

from formal.engine.paths import REPO_ROOT, load_facts
from formal.engine.registry import RepoIR
from formal.engine.verify import _canonical, bind_ir_assertions
from formal.model.extractors.env_graph import extract_env_graph
from formal.model.specs.env_clauses import env_secret_clauses
from formal.model.world import build_world
from tests.test_env_deploy import _B5, _tree

TODAY = date(2026, 12, 26)


def _solve(root: Path, tag: str) -> tuple[z3.CheckSatResult, list[str]]:
    ir = RepoIR(facts={}, priors={})
    extract_env_graph(ir, root)
    w = build_world("t_", facts=load_facts(), env_universe=(ir.env_boundaries, ir.env_vars))
    clause = next(e for _g, t, e in env_secret_clauses(w) if t == tag)
    s = z3.Solver()
    for label, expr in bind_ir_assertions(w, ir):
        s.assert_and_track(expr, label)
    s.assert_and_track(clause, f"clause:{tag}")
    return s.check(), [str(c) for c in s.unsat_core()]


def test_i1_names_the_boundary_and_variable_of_an_unprovided_required_input(tmp_path: Path) -> None:
    assert _solve(_tree(tmp_path / "ok"), "env_required_is_provided")[0] == z3.sat
    root = _tree(tmp_path / "bad", more='      C: "${C:?C is required}"\n')
    status, core = _solve(root, "env_required_is_provided")
    assert status == z3.unsat
    assert any(c.startswith(f"env_req[{_B5}|C]") for c in core)


def test_i4_job_without_environment_or_outside_its_own_environment(tmp_path: Path) -> None:
    root = _tree(tmp_path)
    live = root / "formal" / "pinned" / "live_env_keys.json"
    live.write_text(
        json.dumps(
            {
                "schema_version": 1,
                "observed_on": TODAY.isoformat(),
                "source": "unit-test",
                "github_environment_secrets": {"staging": ["A"], "production": ["B"]},
            }
        ),
        encoding="utf-8",
    )
    wf = root / ".github" / "workflows" / "iac.yml"
    wf.write_text(
        "jobs:\n  s:\n    environment: staging\n    env:\n      X: ${{ secrets.B }}\n"
        "  u:\n    steps:\n      - run: echo ${{ secrets.A }}\n",
        encoding="utf-8",
    )
    status, core = _solve(root, "env_required_is_provided")
    assert status == z3.unsat
    named = {c.split("]")[0] for c in core if c.startswith("env_req[")}
    assert named & {"env_req[B1.staging|B", "env_req[B1.<repo_unscoped>|A"}


def test_i3_sensitive_variable_in_the_plain_channel_is_named(tmp_path: Path) -> None:
    assert _solve(_tree(tmp_path / "ok"), "env_sensitive_not_plain")[0] == z3.sat
    root = _tree(tmp_path / "bad", sdk=', DATABASE_URL = "postgres://x"')
    shutil.copytree(REPO_ROOT / "services" / "canary", root / "services" / "canary")
    shutil.copy(REPO_ROOT / "production.json", root / "production.json")
    shutil.copy(REPO_ROOT / "formal" / "pinned" / "env_sdk_pin.yaml", root / "formal" / "pinned" / "env_sdk_pin.yaml")
    status, core = _solve(root, "env_sensitive_not_plain")
    assert status == z3.unsat
    assert {"env_sens[DATABASE_URL]", "env_plain[DATABASE_URL]"} <= {c.split(":")[0] for c in core}


def test_clause_text_does_not_move_when_a_variable_is_added() -> None:
    small = build_world("pin_", facts=load_facts(), env_universe=(("b1",), ("X",)))
    big = build_world("pin_", facts=load_facts(), env_universe=(("b1", "b2"), ("X", "Y", "Z")))
    texts = [[_canonical(e) for _g, _t, e in env_secret_clauses(w)] for w in (small, big)]
    assert texts[0] == texts[1] and len(texts[0]) == 2


def test_real_repo_satisfies_both_clauses() -> None:
    for tag in ("env_required_is_provided", "env_sensitive_not_plain"):
        assert _solve(REPO_ROOT, tag)[0] == z3.sat
