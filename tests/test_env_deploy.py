"""Env-var graph B4 and B5: stack keys against the module and compose interpolation."""

from __future__ import annotations

import json
import shutil
from pathlib import Path

from lib.repo_reading.env_graph import build_env_graph

REPO_ROOT = Path(__file__).resolve().parents[1]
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
    }
    for rel, text in files.items():
        (tmp / rel).parent.mkdir(parents=True, exist_ok=True)
        (tmp / rel).write_text(text, encoding="utf-8")
    return tmp


def test_b4_and_b5_follow_the_stack_keys_and_the_compose_references(tmp_path: Path) -> None:
    g = build_env_graph(_tree(tmp_path))
    e = g.edges
    assert {_B4, _B5} <= g.boundaries and g.errors == []
    assert {(_B4, "A"), (_B4, "B")} <= set(e["env_prod"])
    assert (_B4, "DATABASE_URL") in e["env_cons"]  # rendered by the module, not set by the stack
    assert (_B4, "DATABASE_URL") not in e["env_prod"]
    assert {(_B5, "A"), (_B5, "B")} <= set(e["env_prod"]) and (_B5, "A") in e["env_req"]
    assert ("A",) in e["env_plain"] and ("DATABASE_URL",) not in e["env_plain"]
    assert (_B5, "D") not in e["env_cons"]  # `${D:-dflt}` unset is the default, not a consumer


def test_container_for_expression_is_resolved_against_names_json(tmp_path: Path) -> None:
    more = '      C: "${BOX_A_CONTAINER:?need}"\n      E: "${FOO_CONTAINER:?need}"\n'
    g = build_env_graph(_tree(tmp_path, more=more))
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
    errors = [m for _l, _g, m in build_env_graph(root).errors]
    assert any("unmodelled_for_key_template" in m for m in errors)


def test_stack_without_an_instance_or_a_compose_reference_has_no_boundary(tmp_path: Path) -> None:
    root = _tree(tmp_path)
    (root / "names.json").write_text(json.dumps({"instances": {}}), encoding="utf-8")
    assert not [b for b in build_env_graph(root).boundaries if b.startswith("B4")]


def test_real_repo_deployment_boundaries() -> None:
    g = build_env_graph(REPO_ROOT)
    e = g.edges
    assert g.errors == []
    assert {
        "B4.stacks/30-apps/production",
        "B5.stacks/30-apps/production/canary",
        "B5.stacks/30-apps/staging/rustfs",
    } <= g.boundaries
    assert [k for k in e["env_req"] if k not in e["env_prod"]] == []
    assert ("B5.stacks/30-apps/production/canary", "POSTGRES_CONTAINER") in e["env_prod"]
    assert [k for k in e["env_sens"] if k in e["env_plain"]] == []


_PROD = "stacks/30-apps/production/main.tf"
_PLATFORM = "stacks/20-platform/main.tf"
_SYNTH = "stacks/30-apps/staging/main.tf"


def _repo_copy(tmp: Path, *, workflows: bool = True, module: str = "stack") -> Path:
    """The parts of the real repository the deployment boundaries read."""
    skip = shutil.ignore_patterns(".terraform", "__pycache__")
    trees = ["stacks", "services", "formal/pinned", *([".github/workflows"] if workflows else [])]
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
    return [m for _l, _g, m in build_env_graph(root).errors]


def _unprovided(root: Path) -> set[tuple[str, str]]:
    edges = build_env_graph(root).edges
    return {k for k in edges["env_req"] if k not in edges["env_prod"]}


def test_sdk_env_is_not_a_pass_through(tmp_path: Path) -> None:
    root = _repo_copy(tmp_path)
    apps_tf = "modules/stack/apps.tf"
    _edit(root, apps_tf, "          SECRET_PATH           = cfg.inst.secret_paths.app\n", "")
    anchor = "        ENVIRONMENT                 = local.app_env\n"
    _edit(
        root,
        apps_tf,
        anchor,
        anchor + "        SECRET_PATH                 = cfg.inst.secret_paths.app\n",
    )
    b5 = "B5.stacks/30-apps/production"
    assert {(f"{b5}/canary", "SECRET_PATH"), (f"{b5}/rustfs", "SECRET_PATH")} <= _unprovided(root)
    g = build_env_graph(root)
    b4 = ("B4.stacks/30-apps/production", "SECRET_PATH")
    assert b4 in g.edges["env_prod"] and b4 not in g.edges["env_cons"]


def test_quoted_keys_and_maps_merged_by_reference_are_read(tmp_path: Path) -> None:
    root = _tree(tmp_path, extra=', "C" = "3"', more='      C: "${C:?}"\n      E: "${E:?}"\n')
    common = 'locals {\n  common = { "E" = "5", "DATABASE_URL" = "x" }\n'
    _edit(root, _SYNTH, "locals {\n", common)
    _edit(root, _SYNTH, "extra_env = merge({", "extra_env = merge(local.common, {")
    g = build_env_graph(root)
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


_CANARY = "B5.stacks/30-apps/production/canary"
_STACK_MODULE = "modules/stack/main.tf"
_FILTER = ": ek => ev if ev != null"


def test_a_null_value_is_not_a_provided_key(tmp_path: Path) -> None:
    root = _tree(tmp_path, extra=", C = null", more='      C: "${C:?}"\n')
    _edit(root, _SYNTH, 'sdk_env      = { A = "1" }', "sdk_env      = { A = null }")
    assert {(_B5, "A"), (_B5, "C")} <= _unprovided(root)
    edges = build_env_graph(root).edges
    assert not {(_B4, "A"), (_B4, "C")} & set(edges["env_prod"])
    assert not {("A",), ("C",)} & set(edges["env_plain"])

    overridden = _tree(tmp_path / "over", extra=", A = null")  # merge() keeps the later null
    assert (_B5, "A") in _unprovided(overridden)


def test_a_null_from_names_json_is_not_a_provided_key(tmp_path: Path) -> None:
    root = _repo_copy(tmp_path)
    assert _unprovided(root) == set()
    doc = json.loads((root / "names.json").read_text(encoding="utf-8"))
    doc["instances"]["canary:production"]["secret_paths"]["app"] = None
    (root / "names.json").write_text(json.dumps(doc), encoding="utf-8")
    assert (_CANARY, "SECRET_PATH") in _unprovided(root)


def test_the_module_filters_apply_to_what_is_delivered(tmp_path: Path) -> None:
    sdk = _repo_copy(tmp_path / "sdk")
    _edit(sdk, _STACK_MODULE, _FILTER, _FILTER + ' && ek != "SERVICE_VERSION"')
    assert (_CANARY, "SERVICE_VERSION") in _unprovided(sdk)
    g = build_env_graph(sdk)
    assert ("B4.stacks/30-apps/production", "SERVICE_VERSION") not in g.edges["env_cons"]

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
    g = build_env_graph(root)
    assert g.errors == [] and _unprovided(root) == set()
    assert ("C",) in g.edges["env_plain"]  # the module's own key reaches Dokploy in plain text
