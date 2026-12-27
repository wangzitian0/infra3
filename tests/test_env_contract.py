"""I2, I5 and I6 as Z3 clauses, the owner-locked allow list, and its ratchet ceiling."""

from __future__ import annotations

from datetime import date
from pathlib import Path

import pytest
import yaml
import z3

from lib.engine.laws import load_laws, load_ratchet
from lib.engine.paths import REPO_ROOT, load_facts
from lib.engine.registry import RepoIR
from lib.engine.verify import _canonical, bind_ir_assertions, verify_repo
from lib.formal.extractors.env_graph import build_env_graph, extract_env_graph, load_env_contract
from lib.formal.specs.env_clauses import env_contract_clauses, env_secret_clauses
from lib.formal.world import build_world
from tests.test_env_deploy import _B4, _B5, _tree

TODAY = date(2026, 12, 26)
_TAGS = (
    "env_producer_has_consumer",
    "env_optional_consumer_declared",
    "env_no_silent_fallback",
    "env_no_alias_names",
)


def _solve(root: Path, tag: str) -> tuple[z3.CheckSatResult, list[str]]:
    ir = RepoIR(facts={}, priors={})
    extract_env_graph(ir, root)
    w = build_world("t_", facts=load_facts(), env_universe=(ir.env_boundaries, ir.env_vars))
    clause = next(e for _g, t, e in env_contract_clauses(w) if t == tag)
    s = z3.Solver()
    for label, expr in bind_ir_assertions(w, ir):
        s.assert_and_track(expr, label)
    s.assert_and_track(clause, f"clause:{tag}")
    return s.check(), [str(c) for c in s.unsat_core()]


def _errors(root: Path) -> list[str]:
    return [m for _l, _g, m in build_env_graph(root, as_of=TODAY).errors]


def _write_contract(root: Path, allow: list | None = None, aliases: list | None = None) -> None:
    def fill(items: list, keys: tuple[str, ...]) -> list:
        return [{**dict.fromkeys(keys, ""), "reason": "a long enough reason", **i} for i in items]

    doc = {
        "schema_version": 1,
        "allow": fill(allow or [], ("boundary", "var")),
        "aliases": fill(aliases or [], ("canonical", "alias")),
    }
    (root / "laws" / "env_contract.yaml").write_text(yaml.safe_dump(doc), encoding="utf-8")


def _declare_rendered_db_url(root: Path) -> None:
    """The module renders DATABASE_URL, which the synthetic stack leaves unset on purpose."""
    _write_contract(root, allow=[{"boundary": _B4, "var": "DATABASE_URL"}])


def test_i2_dead_producer_is_named_and_an_allow_entry_clears_it(tmp_path: Path) -> None:
    root = _tree(tmp_path, extra=', UNUSED = "3"')
    status, core = _solve(root, "env_producer_has_consumer")
    assert status == z3.unsat
    assert any(c.startswith(f"env_prod[{_B4}|UNUSED]") for c in core)
    allow = [{"boundary": _B4, "var": v} for v in ("UNUSED", "DATABASE_URL")]
    _write_contract(root, allow=allow)
    assert _errors(root) == []
    assert _solve(root, "env_producer_has_consumer")[0] == z3.sat


def test_i2_unprovided_optional_consumer_must_be_declared(tmp_path: Path) -> None:
    root = _tree(tmp_path, more='      E: "${E}"\n')
    _declare_rendered_db_url(root)
    status, core = _solve(root, "env_optional_consumer_declared")
    assert status == z3.unsat
    assert any(c.startswith(f"env_cons[{_B5}|E]") for c in core)


def test_i6_banned_alias_name_on_any_boundary_is_named(tmp_path: Path) -> None:
    root = _tree(tmp_path, extra=", S3_ACCESS_KEY_ID = 1", more='      F: "${S3_ACCESS_KEY_ID}"\n')
    _write_contract(root, aliases=[{"canonical": "S3_ACCESS_KEY", "alias": "S3_ACCESS_KEY_ID"}])
    status, core = _solve(root, "env_no_alias_names")
    assert status == z3.unsat
    assert any(c.startswith("env_alias[S3_ACCESS_KEY_ID]") for c in core)


def test_i5_silent_fallbacks_in_the_sidecar_and_in_workflows(tmp_path: Path) -> None:
    root = _tree(tmp_path)
    runner = root / "services" / "otlp" / "alert_runner.py"
    runner.parent.mkdir(parents=True)
    runner.write_text(
        'a = cfg.get("TOKEN_A") or cfg.get("TOKEN_B")\n'
        'b = cfg.get("labels") or cfg.get("common")\n',
        encoding="utf-8",
    )
    (root / ".github" / "workflows" / "iac.yml").write_text(
        "jobs:\n  j:\n    environment: e\n    env:\n      X: ${{ secrets.SEC || '' }}\n",
        encoding="utf-8",
    )
    names = sorted(k[0] for k in build_env_graph(root, as_of=TODAY).edges["env_fallback"])
    assert names == ["SEC", "TOKEN_A"]  # lowercase payload fields are not env names
    status, core = _solve(root, "env_no_silent_fallback")
    assert status == z3.unsat and any(c.startswith("env_fallback[") for c in core)


def test_contract_file_is_schema_validated_and_may_only_shrink(tmp_path: Path) -> None:
    root = _tree(tmp_path)
    _write_contract(root, allow=[{"boundary": _B4, "var": "NOPE"}])
    assert f"env_contract:unused_allow:('{_B4}', 'NOPE')" in _errors(root)
    _write_contract(root, allow=[{"boundary": "B9.ghost", "var": "A"}])
    assert "env_contract:unknown_boundary:('B9.ghost', 'A')" in _errors(root)
    _write_contract(root, allow=[{"boundary": "B9.ghost", "var": "A", "reason": "short"}])
    assert any("env_contract:invalid" in e for e in _errors(root))
    bad = root / "laws" / "env_contract.yaml"
    bad.write_text("schema_version: 1\nextra: 1\n", encoding="utf-8")
    assert load_env_contract(root)[1]
    dup = {"boundary": "B4.x", "var": "A"}
    _write_contract(root, allow=[dup, dup])
    assert load_env_contract(root)[1]
    _write_contract(root, aliases=[{"canonical": "A", "alias": "A"}])
    assert "alias entries need" in load_env_contract(root)[1][0]
    bad.unlink()
    assert _errors(root) == ["env_contract:missing"]


def test_clause_text_does_not_move_when_a_variable_is_added() -> None:
    small = build_world("pin_", facts=load_facts(), env_universe=(("b1",), ("X",)))
    big = build_world("pin_", facts=load_facts(), env_universe=(("b1", "b2"), ("X", "Y", "Z")))
    texts = [
        [_canonical(e) for _g, _t, e in (*env_secret_clauses(w), *env_contract_clauses(w))]
        for w in (small, big)
    ]
    assert texts[0] == texts[1] and len(texts[0]) == 6


def test_real_repo_contract_is_exactly_as_large_as_the_ratchet_allows() -> None:
    g = build_env_graph(REPO_ROOT, as_of=TODAY)
    assert g.errors == []
    ratchet = load_ratchet()
    assert len(g.edges["env_allow"]) == ratchet["max_env_allow"]
    tight = {**ratchet, "max_env_allow": ratchet["max_env_allow"] - 1}
    res = verify_repo(load_facts(), load_laws(), tight)
    assert any(h.startswith("ENV_ALLOW_RATCHET") for h in res.hard_errors)


@pytest.mark.parametrize("tag", _TAGS)
def test_real_repo_satisfies_the_clause(tag: str) -> None:
    assert _solve(REPO_ROOT, tag)[0] == z3.sat
