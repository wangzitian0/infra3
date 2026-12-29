"""Env-var graph B4, B5 and B7: stack keys vs module, compose interpolation, Worker bindings."""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
from datetime import date
from pathlib import Path

import z3

from formal.engine.paths import REPO_ROOT, load_facts
from formal.engine.registry import RepoIR
from formal.engine.verify import bind_ir_assertions
from formal.model.extractors.env_deploy import _compose_refs, _js_env_reads
from formal.model.extractors.env_graph import build_env_graph, extract_env_graph
from formal.model.world import build_world

TODAY = date(2026, 12, 29)
_MODULE = (
    "locals {\n  rendered_env = { for k, s in var.compose_stacks : k => merge(\n"
    "    s.sdk_env == null ? {} : { for ek, ev in "
    "{ A = s.sdk_env.A, DATABASE_URL = s.sdk_env.DATABASE_URL }"
    " : ek => ev if ev != null },\n    s.extra_env) }\n}\n"
    'resource "dokploy_compose" "stack" {\n  env = local.rendered_env[each.key]\n}\n'
)
_STACK = (
    'locals {\n  names = jsondecode(file("${path.module}/../../../names.json"))\n'
    '  app_compose_files = { app = "services/app/compose.yaml" }\n'
    "  compose_stacks = { for app, p in local.app_compose_files : app => {\n"
    '    app          = app\n    env          = "staging"\n'
    '    compose_file = file("${path.module}/../../../${p}")\n'
    '    sdk_env      = { A = "1"%(sdk)s }\n'
    '    extra_env = merge({ B = "2"%(extra)s },\n'
    "      { for k, cname in merge(cfg.inst.store_containers, cfg.inst.part_containers) :\n"
    '        "${upper(replace(k, "-", "_"))}_CONTAINER" => cname })\n'
    '  } if contains(keys(local.names.instances), "${app}:staging") }\n}\n'
    'module "apps" {\n  source         = "../../../modules/stack"\n'
    "  compose_stacks = local.compose_stacks\n}\n"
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
        "formal/pinned/env_contract.yaml": "schema_version: 1\nallow: []\naliases: []\n",
        "formal/pinned/live_env_keys.json": json.dumps(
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


_PROD = "stacks/30-apps/production/main.tf"
_PLATFORM = "stacks/20-platform/main.tf"
_SYNTH = "stacks/30-apps/staging/main.tf"


def _repo_copy(tmp: Path, *, workflows: bool = True, module: str = "stack") -> Path:
    """The parts of the real repository the deployment boundaries read."""
    skip = shutil.ignore_patterns(".terraform", "__pycache__")
    trees = ["stacks", "services", "formal", *([".github/workflows"] if workflows else [])]
    for rel in trees:
        shutil.copytree(REPO_ROOT / rel, tmp / rel, ignore=skip)
    shutil.copytree(REPO_ROOT / "modules" / "stack", tmp / "modules" / module, ignore=skip)
    for rel in ("names.json", "production.json"):
        shutil.copy(REPO_ROOT / rel, tmp / rel)
    return tmp


def _edit(root: Path, rel: str, old: str, new: str) -> None:
    path = root / rel
    text = path.read_text(encoding="utf-8")
    assert old in text, (rel, old)
    path.write_text(text.replace(old, new), encoding="utf-8")


def _messages(root: Path) -> list[str]:
    return [m for _l, _g, m in build_env_graph(root, as_of=TODAY).errors]


def _unprovided(root: Path) -> set[tuple[str, str]]:
    edges = build_env_graph(root, as_of=TODAY).edges
    return {k for k in edges["env_req"] if k not in edges["env_prod"]}


def test_platform_stack_without_an_environment_directory_is_a_boundary(tmp_path: Path) -> None:
    root = _repo_copy(tmp_path)
    g = build_env_graph(root, as_of=TODAY)
    assert {f"B5.stacks/20-platform/{a}" for a in ("otlp", "analytics", "homer")} <= g.boundaries
    assert g.errors == [] and _unprovided(root) == set()
    path = root / _PLATFORM
    dropped = ("VAULT_ADDR ", "SECRET_PATH ")
    kept = [x for x in path.read_text().splitlines() if not x.lstrip().startswith(dropped)]
    path.write_text("\n".join(kept) + "\n", encoding="utf-8")
    missing = {
        (f"B5.stacks/20-platform/{app}", v)
        for app in ("otlp", "analytics")
        for v in ("VAULT_ADDR", "SECRET_PATH")
    }
    assert missing <= _unprovided(root)
    assert _required_without_producer(root)[0] == z3.unsat


def test_sdk_env_is_not_a_pass_through(tmp_path: Path) -> None:
    root = _repo_copy(tmp_path)
    _edit(root, _PROD, "          SECRET_PATH           = cfg.inst.secret_paths.app\n", "")
    anchor = '        ENVIRONMENT                 = "production"\n'
    _edit(
        root,
        _PROD,
        anchor,
        anchor + "        SECRET_PATH                 = cfg.inst.secret_paths.app\n",
    )
    b5 = "B5.stacks/30-apps/production"
    assert {(f"{b5}/canary", "SECRET_PATH"), (f"{b5}/rustfs", "SECRET_PATH")} <= _unprovided(root)
    g = build_env_graph(root, as_of=TODAY)
    b4 = ("B4.stacks/30-apps/production", "SECRET_PATH")
    assert b4 in g.edges["env_prod"] and b4 not in g.edges["env_cons"]


def test_quoted_keys_and_maps_merged_by_reference_are_read(tmp_path: Path) -> None:
    root = _tree(tmp_path, extra=', "C" = "3"', more='      C: "${C:?}"\n      E: "${E:?}"\n')
    common = 'locals {\n  common = { "E" = "5", "DATABASE_URL" = "x" }\n'
    _edit(root, _SYNTH, "locals {\n", common)
    _edit(root, _SYNTH, "extra_env = merge({", "extra_env = merge(local.common, {")
    g = build_env_graph(root, as_of=TODAY)
    assert g.errors == [] and _unprovided(root) == set()
    assert {("C",), ("E",), ("DATABASE_URL",)} <= set(g.edges["env_plain"])


def test_a_map_the_extractor_cannot_follow_is_an_error(tmp_path: Path) -> None:
    root = _tree(tmp_path)
    _edit(root, _SYNTH, "extra_env = merge({", "extra_env = merge(var.more, {")
    assert "B4:stacks/30-apps/staging:app:unmodelled_env_map:extra_env" in _messages(root)


def test_a_conditional_map_is_decided_for_each_app(tmp_path: Path) -> None:
    root = _tree(tmp_path)
    (root / "services" / "other").mkdir()
    (root / "services" / "other" / "compose.yaml").write_text(
        'services:\n  o:\n    environment:\n      A: "${A:?}"\n', encoding="utf-8"
    )
    one = '{ app = "services/app/compose.yaml" }'
    two = '{ app = "services/app/compose.yaml", other = "services/other/compose.yaml" }'
    _edit(root, _SYNTH, one, two)
    conditional = 'sdk_env      = app == "other" ? null : { A = "1" }'
    _edit(root, _SYNTH, 'sdk_env      = { A = "1" }', conditional)
    (root / "names.json").write_text(
        json.dumps({"instances": {"app:staging": {}, "other:staging": {}}}), encoding="utf-8"
    )
    assert ("B5.stacks/30-apps/staging/other", "A") in _unprovided(root)
    assert ("B5.stacks/30-apps/staging/app", "A") not in _unprovided(root)


def test_nothing_extracted_is_never_a_pass(tmp_path: Path) -> None:
    moved = _messages(_repo_copy(tmp_path / "module", module="compose"))
    assert "B4:stacks/20-platform:module_without_rendered_env:../../modules/stack" in moved
    assert "B5:services/otlp/compose.yaml:not_deployed_by_any_stack" in moved

    unparsable = _repo_copy(tmp_path / "names")
    (unparsable / "names.json").write_text("{", encoding="utf-8")
    assert "B4:stacks/20-platform:names.json_unreadable" in _messages(unparsable)

    bare = _repo_copy(tmp_path / "workflows", workflows=False)
    assert "workflow:missing_workflows_directory" in _messages(bare)

    orphan = _repo_copy(tmp_path / "orphan")
    _edit(orphan, _PLATFORM, "services/homer/compose.yaml", "services/otlp/compose.yaml")
    assert "B5:services/homer/compose.yaml:not_deployed_by_any_stack" in _messages(orphan)


def test_compose_reads_in_every_syntax(tmp_path: Path) -> None:
    compose = tmp_path / "compose.yaml"
    compose.write_text(
        "services:\n  a:\n    environment:\n      KEPT:\n"
        '      X: "$BARE ${OUTER:-pre-${INNER}} ${NEED:?set ${HINT}} $$ESCAPED $${ALSO}"\n'
        '      Y: "${MIXED:-d} ${MIXED}"\n'
        "  b:\n    environment:\n      - LISTED\n      - SET=1\n",
        encoding="utf-8",
    )
    refs, req, dflt = _compose_refs(compose)
    assert refs == {"KEPT", "BARE", "OUTER", "INNER", "NEED", "HINT", "MIXED", "LISTED"}
    assert (req, dflt) == ({"NEED"}, {"OUTER"})


def test_worker_reads_by_subscript_and_destructuring() -> None:
    reads, unknown = _js_env_reads(
        "const a = env[\"SUB\"] + env?.['OPT'];\nconst { ONE, TWO: two = 1 } = env;\n"
    )
    assert reads == {"SUB", "OPT", "ONE", "TWO"} and unknown == []
    assert _js_env_reads("env[name]")[1] == ["dynamic_env_read:env[name]"]
    assert _js_env_reads("const { ...rest } = env;")[1] == ["env_rest_element"]
    assert _js_env_reads("const { A = {} } = env;")[1] == ["unmodelled_env_destructuring"]


_CANARY = "B5.stacks/30-apps/production/canary"
_STACK_MODULE = "modules/stack/main.tf"
_FILTER = ": ek => ev if ev != null"


def test_a_null_value_is_not_a_provided_key(tmp_path: Path) -> None:
    root = _tree(tmp_path, extra=", C = null", more='      C: "${C:?}"\n')
    _edit(root, _SYNTH, 'sdk_env      = { A = "1" }', "sdk_env      = { A = null }")
    assert {(_B5, "A"), (_B5, "C")} <= _unprovided(root)
    edges = build_env_graph(root, as_of=TODAY).edges
    assert not {(_B4, "A"), (_B4, "C")} & set(edges["env_prod"])
    assert not {("A",), ("C",)} & set(edges["env_plain"])

    overridden = _tree(tmp_path / "over", extra=", A = null")  # merge() keeps the later null
    assert (_B5, "A") in _unprovided(overridden)


def test_a_null_from_names_json_is_not_a_provided_key(tmp_path: Path) -> None:
    root = _repo_copy(tmp_path)
    assert _unprovided(root) == set()
    doc = json.loads((root / "names.json").read_text(encoding="utf-8"))
    doc["instances"]["canary:production"]["s3_target"] = None
    (root / "names.json").write_text(json.dumps(doc), encoding="utf-8")
    assert {(_CANARY, "S3_BUCKET"), (_CANARY, "S3_ENDPOINT")} <= _unprovided(root)


def test_the_module_filters_apply_to_what_is_delivered(tmp_path: Path) -> None:
    sdk = _repo_copy(tmp_path / "sdk")
    _edit(sdk, _STACK_MODULE, _FILTER, _FILTER + ' && ek != "S3_BUCKET"')
    assert (_CANARY, "S3_BUCKET") in _unprovided(sdk)
    g = build_env_graph(sdk, as_of=TODAY)
    assert ("B4.stacks/30-apps/production", "S3_BUCKET") not in g.edges["env_cons"]

    extra = _repo_copy(tmp_path / "extra")
    filtered = '{ for k, v in s.extra_env : k => v if k != "SECRET_PATH" },'
    _edit(extra, _STACK_MODULE, "      s.extra_env,\n", f"      {filtered}\n")
    assert (_CANARY, "SECRET_PATH") in _unprovided(extra)

    unused = _repo_copy(tmp_path / "unused")
    _edit(unused, _STACK_MODULE, "= local.rendered_env[each.key]", "= {}")
    expected = "B4:stacks/20-platform:module_env_is_not_rendered_env:../../modules/stack"
    assert expected in _messages(unused)


def test_a_compose_resource_written_in_a_stack_is_an_error(tmp_path: Path) -> None:
    root = _repo_copy(tmp_path)
    path = root / _PROD
    direct = '\nresource "dokploy_compose" "direct" {\n  env = {}\n}\n'
    path.write_text(path.read_text(encoding="utf-8") + direct, encoding="utf-8")
    assert "B4:stacks/30-apps/production:direct_dokploy_compose:direct" in _messages(root)


def test_module_literals_and_tomap_are_read(tmp_path: Path) -> None:
    root = _tree(tmp_path, more='      C: "${C:?}"\n')
    _edit(root, "modules/stack/main.tf", "s.extra_env) }", 's.extra_env, { C = "1" }) }')
    _edit(root, _SYNTH, "extra_env = merge(", "extra_env = tomap(merge(")
    _edit(root, _SYNTH, "=> cname })\n", "=> cname }))\n")
    g = build_env_graph(root, as_of=TODAY)
    assert g.errors == [] and _unprovided(root) == set()
    assert ("C",) in g.edges["env_plain"]  # the module's own key reaches Dokploy in plain text


def test_env_kinds_come_from_a_module_that_imports_nothing() -> None:
    no_extras = "sys.modules.update(dict.fromkeys(('z3', 'pydantic', 'packaging', 'hcl2')))"
    for blocked, module in (
        # env_graph imports env_workflow, which scripts/watchdog_report.py imports
        (no_extras, "formal.model.extractors.env_graph"),
        ("sys.modules['formal.engine.registry'] = None", "formal.model.env_world"),  # no cycle
    ):
        code = f"import sys\n{blocked}\nimport {module}\n"
        subprocess.run([sys.executable, "-c", code], cwd=REPO_ROOT, check=True)
