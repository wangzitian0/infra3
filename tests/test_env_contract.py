"""Z3 clauses on settings: the declared list of reads with no supplier, and silent fallbacks."""

from __future__ import annotations

import json
from datetime import date
from pathlib import Path

import hcl2
import pytest
import yaml
import z3

from formal.engine.laws import load_laws, load_ratchet
from formal.engine.paths import REPO_ROOT, load_facts
from formal.engine.registry import RepoIR
from formal.engine.verify import _canonical, bind_ir_assertions, verify_repo
from formal.model.extractors.env_deploy import _env_keys, _parse
from formal.model.extractors.env_graph import build_env_graph, extract_env_graph, load_env_contract
from formal.model.extractors.env_sdk import load_sdk_contract
from formal.model.specs.env_clauses import env_contract_clauses, env_secret_clauses
from formal.model.world import build_world
from tests.test_env_deploy import _B4, _B5, _tree

TODAY = date(2026, 12, 29)
_TAGS = ("env_optional_consumer_declared", "env_no_silent_fallback")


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


def _write_contract(root: Path, allow: list) -> None:
    entries = [{"reason": "a long enough reason", **entry} for entry in allow]
    doc = {"schema_version": 1, "allow": entries}
    path = root / "formal" / "pinned" / "env_contract.yaml"
    path.write_text(yaml.safe_dump(doc), encoding="utf-8")


def test_a_read_with_no_supplier_must_be_declared(tmp_path: Path) -> None:
    root = _tree(tmp_path, more='      E: "${E}"\n')
    # The module renders DATABASE_URL, which the synthetic stack leaves unset on purpose.
    rendered = {"boundary": _B4, "var": "DATABASE_URL"}
    _write_contract(root, [rendered])
    status, core = _solve(root, "env_optional_consumer_declared")
    assert status == z3.unsat
    assert any(c.startswith(f"env_cons[{_B5}|E]") for c in core)
    _write_contract(root, [rendered, {"boundary": _B5, "var": "E"}])
    assert _errors(root) == []
    assert _solve(root, "env_optional_consumer_declared")[0] == z3.sat


def test_contract_file_is_schema_validated_and_each_entry_must_match(tmp_path: Path) -> None:
    root = _tree(tmp_path, extra=', UNUSED = "3"')
    # UNUSED is supplied and never read: an entry for it excuses nothing.
    _write_contract(root, [{"boundary": _B4, "var": "UNUSED"}])
    assert f"env_contract:unused_allow:('{_B4}', 'UNUSED')" in _errors(root)
    _write_contract(root, [{"boundary": _B4, "var": "NOPE"}])
    assert f"env_contract:unused_allow:('{_B4}', 'NOPE')" in _errors(root)
    _write_contract(root, [{"boundary": "B9.ghost", "var": "A"}])
    assert "env_contract:unknown_boundary:('B9.ghost', 'A')" in _errors(root)
    _write_contract(root, [{"boundary": "B9.ghost", "var": "A", "reason": "short"}])
    assert any("env_contract:invalid" in e for e in _errors(root))
    bad = root / "formal" / "pinned" / "env_contract.yaml"
    bad.write_text("schema_version: 1\nextra: 1\n", encoding="utf-8")
    assert load_env_contract(root)[1]
    duplicate = {"boundary": "B4.x", "var": "A"}
    _write_contract(root, [duplicate, duplicate])
    assert "unique boundary and var" in load_env_contract(root)[1][0]
    bad.unlink()
    assert _errors(root) == ["env_contract:missing"]


def test_real_repo_contract_is_exactly_as_large_as_the_ratchet_allows() -> None:
    g = build_env_graph(REPO_ROOT, as_of=TODAY)
    assert g.errors == []
    ratchet = load_ratchet()
    assert len(g.edges["env_allow"]) == ratchet["max_env_allow"]
    tight = {**ratchet, "max_env_allow": ratchet["max_env_allow"] - 1}
    res = verify_repo(load_facts(), load_laws(), tight)
    assert any(h.startswith("ENV_ALLOW_RATCHET") for h in res.hard_errors)


def test_i5_name_to_name_fallbacks_in_workflows_python_and_compose(tmp_path: Path) -> None:
    nested = '      G: "${NEW_NAME:-${OLD_NAME}}"\n'
    root = _tree(tmp_path, more=nested + '      H: "${KEPT:-x}${NEXT}"\n')
    source = root / "services" / "svc" / "main.py"
    source.parent.mkdir(parents=True)
    source.write_text(
        'a = os.getenv("GETENV_A") or os.getenv("GETENV_B")\n'
        'b = (os.environ.get("STRIP_A") or "").strip() or os.environ["STRIP_B"]\n'
        'c = getenv("DEFAULT_A", environ.get("DEFAULT_B"))\n'
        'd = os.getenv("SAME") or os.getenv("SAME") or "literal"\n'
        'e = os.getenv("LITERAL", "x") or ""\n',
        encoding="utf-8",
    )
    (root / ".github" / "workflows" / "iac.yml").write_text(
        "jobs:\n  j:\n    environment: e\n    if: env.GATE_A || env.GATE_B\n    env:\n"
        "      X: ${{ secrets.WF_A || vars.WF_B || secrets.WF_C }}\n"
        "      Y: ${{ secrets['wf_d'] || VARS.WF_E }}\n"
        "      Z: ${{ (secrets.WF_F) || (secrets.WF_G) }}\n"
        "      N: ${{ secrets.WF_NULL || null }}\n",
        encoding="utf-8",
    )
    g = build_env_graph(root, as_of=TODAY)
    assert sorted(k[0] for k in g.edges["env_fallback"]) == [
        "DEFAULT_A",
        "GETENV_A",
        "NEW_NAME",
        "STRIP_A",
        "WF_A",
        "WF_B",
        "WF_D",
        "WF_F",
        "WF_NULL",
    ]
    assert _solve(root, "env_no_silent_fallback")[0] == z3.unsat
    source.write_text("def broken(:\n", encoding="utf-8")
    assert "python:services/svc/main.py:unparsable" in _errors(root)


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


def test_clause_text_does_not_move_when_a_variable_is_added() -> None:
    small = build_world("pin_", facts=load_facts(), env_universe=(("b1",), ("X",)))
    big = build_world("pin_", facts=load_facts(), env_universe=(("b1", "b2"), ("X", "Y", "Z")))
    texts = [
        [_canonical(e) for _g, _t, e in (*env_secret_clauses(w), *env_contract_clauses(w))]
        for w in (small, big)
    ]
    assert texts[0] == texts[1] and len(texts[0]) == 4


@pytest.mark.parametrize("tag", _TAGS)
def test_real_repo_satisfies_the_clause(tag: str) -> None:
    assert _solve(REPO_ROOT, tag)[0] == z3.sat


def test_the_shared_module_declares_every_setting_that_the_sdk_requires() -> None:
    sdk, errs = load_sdk_contract(REPO_ROOT)
    assert errs == [] and sdk is not None
    known = set(sdk.fields) | set(sdk.shared_sensitive)
    must = {n for n, f in sdk.fields.items() if f["required"] or f["group"] == "runtime_identity"}
    declared, _ = _env_keys(_parse(REPO_ROOT / "modules" / "stack" / "variables.tf"), ("sdk_env",))
    assert must and must <= declared <= known


def test_the_evaluator_is_given_the_apps_that_the_release_pin_names() -> None:
    compose = yaml.safe_load((REPO_ROOT / "services/otlp/compose.yaml").read_text(encoding="utf-8"))
    environment = compose["services"]["alert-bridge"]["environment"]
    assert environment["EXPECTED_PROD_APP_CONTAINERS"] == "${EXPECTED_PROD_APP_CONTAINERS:-}"
    with (REPO_ROOT / "stacks/20-platform/main.tf").open(encoding="utf-8") as file:
        stack = hcl2.load(file)
    [names] = [
        json.dumps(block["expected_prod_app_containers"])
        for block in stack["locals"]
        if "expected_prod_app_containers" in block
    ]
    assert "local.prod_pin.apps" in names and "local.names.instances" in names
    [module] = [m for m in stack["module"] if '"platform"' in m]
    wired = json.dumps(module['"platform"'])
    assert '"EXPECTED_PROD_APP_CONTAINERS": "${local.expected_prod_app_containers}"' in wired
