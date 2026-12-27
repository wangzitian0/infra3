"""Env-var graph B4, B5 and B7: stack keys vs module, compose interpolation, Worker bindings."""

from __future__ import annotations

import json
from datetime import date
from pathlib import Path

import z3

from lib.engine.paths import REPO_ROOT, load_facts
from lib.engine.registry import RepoIR
from lib.engine.verify import bind_ir_assertions
from lib.formal.extractors.env_graph import build_env_graph, extract_env_graph
from lib.formal.world import build_world

TODAY = date(2026, 12, 26)
_MODULE = (
    "locals {\n  rendered_env = { for k, s in var.compose_stacks : k => merge(\n"
    "    s.sdk_env == null ? {} : { for ek, ev in { A = s.sdk_env.A, DATABASE_URL = s.sdk_env.D }"
    " : ek => ev if ev != null },\n    s.extra_env) }\n}\n"
)
_STACK = (
    'locals {\n  app_compose_files = { app = "services/app/compose.yaml" }\n'
    "  compose_stacks = { for app, p in local.app_compose_files : app => {\n"
    '    sdk_env = { A = "1"%(sdk)s }\n'
    '    extra_env = merge({ B = "2"%(extra)s },\n'
    "      { for k, cname in merge(cfg.inst.store_containers, cfg.inst.part_containers) :\n"
    '        "${upper(replace(k, "-", "_"))}_CONTAINER" => cname })\n'
    "  } }\n}\n"
)
_COMPOSE = (
    "services:\n  app:\n    environment:\n"
    '      A: "${A:?need A}"\n      B: "${B}"\n      D: "${D:-dflt}"\n%(more)s'
)
_WORKER_TF = (
    'resource "cloudflare_workers_script" "w" {\n'
    '  content  = file("${path.module}/../../services/w/worker.js")\n'
    '  bindings = [{ type = "plain_text", name = "BOUND", text = "x" },'
    ' { type = "plain_text", name = "DEAD", text = "x" }]\n}\n'
)
_B4 = "B4.stacks/30-apps/staging"
_B5 = "B5.stacks/30-apps/staging/app"


def _tree(tmp: Path, *, sdk: str = "", extra: str = "", more: str = "") -> Path:
    files = {
        "names.json": json.dumps(
            {
                "instances": {
                    "app:staging": {
                        "store_containers": {"box-a": "x"},
                        "part_containers": {"worker": "y"},
                    }
                }
            }
        ),
        "modules/stack/main.tf": _MODULE,
        "stacks/30-apps/staging/main.tf": _STACK % {"sdk": sdk, "extra": extra},
        "services/app/compose.yaml": _COMPOSE % {"more": more},
        ".github/workflows/iac.yml": "jobs: {}\n",
        "laws/env_contract.yaml": "schema_version: 1\nallow: []\naliases: []\n",
        "laws/live_env_keys.json": json.dumps(
            {
                "schema_version": 1,
                "observed_on": TODAY.isoformat(),
                "source": "unit-test",
                "github_environment_secrets": {},
            }
        ),
    }
    for rel, text in files.items():
        (tmp / rel).parent.mkdir(parents=True, exist_ok=True)
        (tmp / rel).write_text(text, encoding="utf-8")
    return tmp


def _required_without_producer(root: Path) -> tuple[z3.CheckSatResult, list[str]]:
    ir = RepoIR(facts={}, priors={})
    extract_env_graph(ir, root)
    w = build_world("t_", facts=load_facts(), env_universe=(ir.env_boundaries, ir.env_vars))
    b, v = z3.Const("b", w.env.prod.domain(0)), z3.Const("v", w.env.prod.domain(1))
    s = z3.Solver()
    for label, expr in bind_ir_assertions(w, ir):
        s.assert_and_track(expr, label)
    s.assert_and_track(z3.ForAll([b, v], z3.Implies(w.env.req(b, v), w.env.prod(b, v))), "i1")
    return s.check(), [str(c) for c in s.unsat_core()]


def test_b4_and_b5_follow_the_stack_keys_and_the_compose_references(tmp_path: Path) -> None:
    g = build_env_graph(_tree(tmp_path), as_of=TODAY)
    e = g.edges
    assert {_B4, _B5} <= g.boundaries and g.errors == []
    assert {(_B4, "A"), (_B4, "B")} <= set(e["env_prod"])
    assert (_B4, "DATABASE_URL") in e["env_cons"]  # rendered by the module, not set by the stack
    assert (_B4, "DATABASE_URL") not in e["env_prod"]
    assert {(_B5, "A"), (_B5, "B")} <= set(e["env_prod"]) and (_B5, "A") in e["env_req"]
    assert ("A",) in e["env_plain"] and ("DATABASE_URL",) not in e["env_plain"]
    assert (_B5, "D") not in e["env_cons"]  # `${D:-dflt}` unset is the default, not a consumer


def test_required_compose_variable_without_a_producer_is_named_by_the_core(tmp_path: Path) -> None:
    assert _required_without_producer(_tree(tmp_path))[0] == z3.sat
    root = _tree(tmp_path / "bad", more='      C: "${C:?C is required}"\n')
    status, core = _required_without_producer(root)
    assert status == z3.unsat
    assert any(c.startswith(f"env_req[{_B5}|C]") for c in core)


def test_container_for_expression_is_resolved_against_names_json(tmp_path: Path) -> None:
    more = '      C: "${BOX_A_CONTAINER:?need}"\n      E: "${FOO_CONTAINER:?need}"\n'
    g = build_env_graph(_tree(tmp_path, more=more), as_of=TODAY)
    assert g.errors == []
    assert "container key template" in g.edges["env_prod"][(_B4, "BOX_A_CONTAINER")]
    assert (_B5, "BOX_A_CONTAINER") in g.edges["env_prod"]
    assert (_B5, "FOO_CONTAINER") not in g.edges["env_prod"]  # no such container in names.json
    assert (_B5, "FOO_CONTAINER") in g.edges["env_req"]


def test_unknown_for_key_template_is_an_extraction_error(tmp_path: Path) -> None:
    root = _tree(tmp_path)
    stack = root / "stacks/30-apps/staging/main.tf"
    stack.write_text(
        stack.read_text().replace("_CONTAINER", "_OTHER"), encoding="utf-8"
    )
    errors = [m for _l, _g, m in build_env_graph(root, as_of=TODAY).errors]
    assert any("unmodelled_for_key_template" in m for m in errors)


def test_stack_without_an_instance_or_a_compose_reference_has_no_boundary(tmp_path: Path) -> None:
    root = _tree(tmp_path)
    (root / "names.json").write_text(json.dumps({"instances": {}}), encoding="utf-8")
    assert not [b for b in build_env_graph(root, as_of=TODAY).boundaries if b.startswith("B4")]


def test_b7_binds_worker_bindings_against_script_reads(tmp_path: Path) -> None:
    root = _tree(tmp_path)
    (root / "stacks" / "10-base").mkdir(parents=True)
    (root / "stacks/10-base/watchdog.tf").write_text(_WORKER_TF, encoding="utf-8")
    js = root / "services" / "w" / "worker.js"
    js.parent.mkdir(parents=True)
    js.write_text("export default { f(env) { return env.BOUND + env.UNBOUND; } };\n", "utf-8")
    g = build_env_graph(root, as_of=TODAY)
    prod = {k[1] for k in g.edges["env_prod"] if k[0] == "B7.w"}
    cons = {k[1] for k in g.edges["env_cons"] if k[0] == "B7.w"}
    assert (prod, cons) == ({"BOUND", "DEAD"}, {"BOUND", "UNBOUND"})
    js.unlink()
    errors = [m for _l, _g, m in build_env_graph(root, as_of=TODAY).errors]
    assert any("B7:w:script_not_found" in m for m in errors)


def test_real_repo_deployment_boundaries() -> None:
    g = build_env_graph(REPO_ROOT, as_of=TODAY)
    e = g.edges
    assert g.errors == []
    assert {
        "B4.stacks/30-apps/production",
        "B5.stacks/30-apps/production/canary",
        "B5.stacks/30-apps/staging/rustfs",
        "B7.watchdog",
    } <= g.boundaries
    assert [k for k in e["env_req"] if k not in e["env_prod"]] == []
    assert ("B7.watchdog", "WATCHDOG_STATE") in e["env_prod"]  # a KV binding is a producer
    assert ("B5.stacks/30-apps/production/canary", "POSTGRES_CONTAINER") in e["env_prod"]
    assert [k for k in e["env_sens"] if k in e["env_plain"]] == []
