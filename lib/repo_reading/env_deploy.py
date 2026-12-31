"""Stage 1 env-var graph, deployment boundaries B4 and B5 (HCL and YAML AST based).

A deployment is one `compose_stacks` entry of a module call in any directory under `stacks/`.
Each entry is evaluated on its own (env_hcl.py), so a conditional map is decided per app.
The module's `local.rendered_env` is then evaluated over that entry: the keys with a non-null
value are what is delivered, so the module's own filters and literals apply. A key the stack
sets to null is not passed at all.

B4 `B4.<stack>`: keys the stack passes as `sdk_env` / `extra_env` against what the called module
   consumes. `sdk_env` is a typed object, so OpenTofu drops undeclared attributes: a key counts
   as consumed only if `rendered_env` renders it. Only `extra_env` is a pass-through, counted as
   consumed when the compose file of an app that receives the key reads it.
B5 `B5.<stack>/<app>`: the delivered keys against the compose file's interpolations and
   pass-through `environment` entries. Only names the compose reads are recorded as produced.

Extraction fails closed: an unmodelled env map, a module without `rendered_env` or whose
`dokploy_compose` does not use it, a `dokploy_compose` written directly in a stack, an unreadable
names.json or a compose file that no stack deploys is an error, never an empty boundary. One
`for` key expression is modelled (the `*_CONTAINER` keys, resolved against the instance
containers in names.json); any other `for` key template under an env map is an error.

Known limits: a branch of an undecided condition counts, and so does a value the evaluator
cannot decide (`try(x, null)` with `x` absent is one); a nested compose reference is not
required.
"""

from __future__ import annotations

import json
import posixpath
from collections import Counter
from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from typing import Any

from lib.repo_reading.compose import interpolations as _interpolations
from lib.repo_reading.compose import leaves as _leaves
from lib.repo_reading.compose import passed_through as _passed_through
from lib.repo_reading.env_hcl import (
    UNKNOWN,
    Evaluator,
    File,
    Obj,
    Typed,
    top_blocks,
)
from lib.ssot import load_yaml_text

_STACK_ENV_ATTRS = ("sdk_env", "extra_env")
# The one `for` key expression modelled: one `<UPPER_SNAKE(container key)>_CONTAINER` per entry of
# the instance store/part containers in names.json.
_CONTAINER_KEYS = (
    '${{for k, cname in merge(cfg.inst.store_containers, cfg.inst.part_containers) : '
    '"${upper(replace(k, "-", "_"))}_CONTAINER" => cname}}'
)
_FROM_CONTAINERS: Any = object()
_MODULE_ENV = "${local.rendered_env[each.key]}"  # the `env` of the module's dokploy_compose
_GATE = ("R-013", "V-M2-05")


@dataclass(frozen=True)
class _Module:
    path: str
    named: frozenset[str]  # every key `rendered_env` names
    merges_extra: bool
    env_is_rendered: bool  # each dokploy_compose takes `env` from `rendered_env`
    locals_: dict[str, Any]
    apps_tree: Any = None
    apps_locals: dict[str, Any] | None = None


@dataclass(frozen=True)
class _Deployment:
    key: str  # the `compose_stacks` key
    compose: Path
    rendered: frozenset[str]  # what the module renders from `sdk_env`
    has_sdk: bool
    sdk: frozenset[str]  # keys of `sdk_env` with a value
    extra: frozenset[str]  # literal keys of `extra_env` with a value
    containers: frozenset[str]  # keys of the container `for` expression in `extra_env`
    delivered: frozenset[str]  # keys of `rendered_env` with a value


def _walk(node: Any) -> Any:
    yield node
    for ch in getattr(node, "children", None) or ():
        if hasattr(ch, "children"):
            yield from _walk(ch)


def _env_keys(root: Any, names: tuple[str, ...]) -> tuple[set[str], list[str]]:
    """Return (static keys, serialized `for` key expressions) under the `names` attributes."""
    from hcl2.rules.base import AttributeRule
    from hcl2.rules.containers import ObjectElemKeyRule, ObjectElemRule
    from hcl2.rules.for_expressions import ForObjectExprRule

    static: set[str] = set()
    dynamic: list[str] = []
    for n in _walk(root):
        if isinstance(n, ObjectElemRule):
            key, value = n.key.serialize(), n.expression
        elif isinstance(n, AttributeRule):
            key, value = n.identifier.serialize(), n.expression
        else:
            continue
        if str(key).strip('"') not in names:
            continue
        static.update(
            str(k.serialize()).strip('"')
            for k in _walk(value)
            if isinstance(k, ObjectElemKeyRule)
        )
        for f in _walk(value):
            if isinstance(f, ForObjectExprRule):
                dynamic.append(str(f.serialize()))
    return static, dynamic


@lru_cache(maxsize=256)
def _parse_hcl_tree(text: str) -> Any:
    import hcl2

    return hcl2.parses(text)


def _parse(path: Path) -> Any:
    return _parse_hcl_tree(path.read_text(encoding="utf-8"))


def _stack_sources(root: Path) -> Iterator[tuple[str, list[Path]]]:
    """Every directory under `stacks/` passing `compose_stacks` or `app_environment`."""
    by_dir: dict[Path, list[Path]] = {}
    for tf in sorted((root / "stacks").rglob("*.tf")):
        if ".terraform" not in tf.parts:
            by_dir.setdefault(tf.parent, []).append(tf)
    for directory, files in by_dir.items():
        if any(
            k in f.read_text(encoding="utf-8")
            for f in files
            for k in ("compose_stacks", "app_environment")
        ):
            yield directory.relative_to(root).as_posix(), files


def _locals(blocks: Iterable[tuple[str, dict[str, Any]]]) -> dict[str, Any]:
    return {n: e for kind, attrs in blocks if kind == "locals" for n, e in attrs.items()}


def _read_module(root: Path, path: str) -> _Module | None:
    """The stack module at `path`, or None without a `rendered_env` local."""
    from lib.repo_reading.hcl import extract_hcl_resources

    main = root / path / "main.tf"
    if not main.is_file():
        return None
    tree = _parse(main)
    locals_ = _locals(top_blocks(tree))
    if "rendered_env" not in locals_:
        return None
    keys, _ = _env_keys(tree, ("rendered_env",))
    composes, _dups, _err = extract_hcl_resources(main, frozenset({"dokploy_compose"}))
    apps_path = root / path / "apps.tf"
    apps_tree = _parse(apps_path) if apps_path.is_file() else None
    apps_locals = _locals(top_blocks(apps_tree)) if apps_tree is not None else None
    return _Module(
        path=path,
        named=frozenset(keys),
        merges_extra=".extra_env" in str(locals_["rendered_env"].serialize()),
        env_is_rendered=bool(composes) and all(b.get("env") == _MODULE_ENV for *_, b in composes),
        locals_=locals_,
        apps_tree=apps_tree,
        apps_locals=apps_locals,
    )


def _delivered(module: _Module, key: str, entry: Obj) -> frozenset[str] | None:
    """Evaluate `local.rendered_env[key]` of the module: the keys that get a value."""
    variables = Obj(
        {
            "compose_stacks": lambda: Obj({key: lambda: entry}),
            "app_environment": lambda: None,
        }
    )
    merged_locals = {**(module.apps_locals or {}), **module.locals_}
    docs = {"names.json": {"instances": {}, "shared": {"bao": {"internal_host": "", "port": 0}}}}
    ev = Evaluator(module.path, merged_locals, docs, variables)
    rendered = ev.eval(module.locals_["rendered_env"])
    env = rendered[key]() if isinstance(rendered, Obj) and key in rendered else None
    if not isinstance(env, Obj):
        return None
    return frozenset(k for k, t in env.items() if t() is not None)


def _read_names(root: Path) -> dict[str, Any] | None:
    try:
        doc = json.loads((root / "names.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    return doc if isinstance(doc, dict) and isinstance(doc.get("instances"), dict) else None


def _deployment(
    root: Path,
    key: str,
    entry: Any,
    ev: Evaluator,
    names_doc: dict[str, Any] | None,
    module: _Module,
    errors: list[str],
) -> _Deployment | None:
    attrs = entry if isinstance(entry, Obj) else Obj()
    app, env, compose = (
        attrs[a]() if a in attrs else UNKNOWN for a in ("app", "env", "compose_file")
    )
    if not (isinstance(app, str) and isinstance(env, str) and isinstance(compose, File)):
        errors.append(f"{key}:unmodelled_deployment")
        return None
    path = root / compose.path
    if not (compose.path.startswith("services/") and path.is_file()):
        errors.append(f"{key}:compose_file_not_found:{compose.path}")
        return None
    inst = ((names_doc or {}).get("instances") or {}).get(f"{app}:{env}") or {}
    containers = [
        f"{str(k).upper().replace('-', '_')}_CONTAINER"
        for field in ("store_containers", "part_containers")
        for k in (inst.get(field) or {})
    ]
    ev.special = lambda text: (
        Obj({n: (lambda: _FROM_CONTAINERS) for n in containers})
        if text == _CONTAINER_KEYS
        else None
    )
    maps: dict[str, Any] = {}
    for attr in _STACK_ENV_ATTRS:
        value = attrs[attr]() if attr in attrs else None
        if value is not None and not isinstance(value, Obj):
            errors.append(f"{key}:unmodelled_env_map:{attr}")
            value = None
        maps[attr] = value
    sdk = maps["sdk_env"]
    extra = maps["extra_env"] or Obj()
    delivered = _delivered(
        module,
        key,
        Typed(
            {
                **attrs,
                "sdk_env": lambda: None if sdk is None else Typed(sdk),
                "extra_env": lambda: extra,
            }
        ),
    )
    if delivered is None:
        errors.append(f"{key}:unmodelled_rendered_env")
        return None
    values = {k: t() for k, t in extra.items()}
    containers = frozenset(k for k, v in values.items() if v is _FROM_CONTAINERS)
    return _Deployment(
        key=key,
        compose=path,
        rendered=module.named,
        has_sdk=sdk is not None,
        sdk=frozenset(k for k, t in (sdk or Obj()).items() if t() is not None),
        extra=frozenset(k for k, v in values.items() if v is not None) - containers,
        containers=containers,
        delivered=delivered,
    )


def _deployments(
    root: Path, stack: str, files: list[Path], names_doc: dict[str, Any] | None, errors: list[str]
) -> list[_Deployment]:
    trees = []
    for tf in files:
        try:
            trees.append(_parse(tf))
        except Exception as exc:  # any parser failure fails closed
            errors.append(f"{tf.name}:unparsable:{type(exc).__name__}")
    for tree in trees:
        _, templates = _env_keys(tree, _STACK_ENV_ATTRS)
        for t in sorted(set(templates) - {_CONTAINER_KEYS}):
            errors.append(f"unmodelled_for_key_template:{t[:80]}")
    blocks = [b for tree in trees for b in top_blocks(tree)]
    ev = Evaluator(
        stack, _locals(blocks), {"names.json": names_doc} if names_doc else {}, root=root
    )
    out: list[_Deployment] = []
    for kind, attrs in blocks:
        if kind != "module" or ("compose_stacks" not in attrs and "app_environment" not in attrs):
            continue
        source = ev.eval(attrs["source"]) if "source" in attrs else UNKNOWN
        module = None
        if isinstance(source, str):
            module = _read_module(root, posixpath.normpath(f"{stack}/{source}"))
        if module is None:
            errors.append(f"module_without_rendered_env:{source}")
            continue
        if not module.merges_extra:
            errors.append(f"module_does_not_merge_extra_env:{source}")
        if not module.env_is_rendered:
            errors.append(f"module_env_is_not_rendered_env:{source}")
        if "compose_stacks" in attrs:
            target_ev = ev
            entries = ev.eval(attrs["compose_stacks"])
        else:
            if not module.apps_locals or "app_compose_stacks" not in module.apps_locals:
                errors.append(f"module_without_app_compose_stacks:{source}")
                continue
            _, app_templates = _env_keys(module.apps_tree, _STACK_ENV_ATTRS)
            for t in sorted(set(app_templates) - {_CONTAINER_KEYS}):
                errors.append(f"unmodelled_for_key_template:{t[:80]}")
            docs: dict[str, Any] = {}
            if names_doc:
                docs["names.json"] = names_doc
            prod_path = root / "production.json"
            if prod_path.is_file():
                try:
                    docs["production.json"] = json.loads(prod_path.read_text(encoding="utf-8"))
                except (OSError, ValueError) as exc:
                    errors.append(f"production.json_unreadable:{type(exc).__name__}")
            mod_vars = Obj({k: ev.lazy(v, {}) for k, v in attrs.items()})
            target_ev = Evaluator(module.path, module.apps_locals, docs, mod_vars, root=root)
            entries = target_ev.eval(module.apps_locals["app_compose_stacks"])
        if not isinstance(entries, Obj):
            errors.append("unmodelled_compose_stacks")
            continue
        for key, entry in sorted(entries.items()):
            dep = _deployment(root, key, entry(), target_ev, names_doc, module, errors)
            if dep is not None:
                out.append(dep)
    return out


@lru_cache(maxsize=64)
def _compose_info(
    text: str,
) -> tuple[frozenset[str], frozenset[str], frozenset[str]]:
    """Parse compose YAML once: (all read vars, required, always-defaulted)."""
    doc = load_yaml_text(text)
    req: set[str] = set()
    defaulted: set[str] = set()
    bare = _passed_through(doc)
    for leaf in _leaves(doc):
        for name, op, nested in _interpolations(leaf):
            (defaulted if op in ("-", ":-") else bare).add(name)
            if op in ("?", ":?") and not nested:
                req.add(name)
    return (
        frozenset(bare | defaulted),
        frozenset(req),
        frozenset(defaulted - bare),
    )


def _add_stack(g: Any, root: Path, stack: str, deployments: list[_Deployment]) -> None:
    b4 = f"B4.{stack}"
    g.boundaries.add(b4)
    uses = Counter(d.compose for d in deployments)
    consumed: set[str] = set()
    containers: set[str] = set()
    for d in deployments:
        b5 = f"B5.{stack}/{d.compose.parent.name if uses[d.compose] == 1 else d.key}"
        g.boundaries.add(b5)
        refs, req, dflt = _compose_info(d.compose.read_text(encoding="utf-8"))
        rel = d.compose.relative_to(root).as_posix()
        for v in sorted(refs):
            if v in d.delivered:
                g.add("env_prod", (b5, v), f"{stack}:sdk_env/extra_env")
            if v in d.delivered or v not in dflt:  # an unset `${V:-default}` is the default
                g.add("env_cons", (b5, v), rel)
            if v in req:
                g.add("env_req", (b5, v), f"{rel}:${{{v}:?}}")
        consumed |= d.extra & refs
        containers |= d.containers & refs
        if d.has_sdk:  # less the `sdk_env` keys the module filters out again
            consumed |= d.rendered - (d.sdk - d.delivered)
    keys = {v for d in deployments for v in d.sdk | d.extra}
    for v in sorted(keys):
        g.add("env_prod", (b4, v), f"{stack}:{v}")
    for v in sorted({v for d in deployments for v in d.delivered}):
        g.add("env_plain", (v,), f"{stack}: set in the Dokploy plain-text environment")
    for v in sorted(consumed):
        g.add("env_cons", (b4, v), f"{stack}: module render or app compose")
    for v in sorted(containers - keys):  # names the container for-expression yields
        g.add("env_prod", (b4, v), f"{stack}:container key template over names.json")
        g.add("env_cons", (b4, v), f"{stack}: module render or app compose")


def _direct_composes(root: Path) -> Iterator[str]:
    """`dokploy_compose` resources under `stacks/`: no boundary would see their environment."""
    from lib.repo_reading.hcl import extract_hcl_resources

    for tf in sorted((root / "stacks").rglob("*.tf")):
        if ".terraform" in tf.parts:
            continue
        items, _dups, err = extract_hcl_resources(tf, frozenset({"dokploy_compose"}))
        stack = tf.parent.relative_to(root).as_posix()
        if err:
            yield f"{stack}:{err}"
        for _rtype, name, _body in items:
            yield f"{stack}:direct_dokploy_compose:{name}"


def add_b4_b5(g: Any, root: Path) -> None:
    """Add B4 and B5 for every deployment; a compose file that none deploys is an error."""
    if not (root / "stacks").is_dir():
        return
    g.errors.extend((*_GATE, f"B4:{e}") for e in _direct_composes(root))
    names_doc = _read_names(root)
    deployed: set[Path] = set()
    for stack, files in _stack_sources(root):
        if names_doc is None:
            g.errors.append((*_GATE, f"B4:{stack}:names.json_unreadable"))
        errors: list[str] = []
        deployments = _deployments(root, stack, files, names_doc, errors)
        g.errors.extend((*_GATE, f"B4:{stack}:{e}") for e in errors)
        if deployments:
            _add_stack(g, root, stack, deployments)
            deployed |= {d.compose for d in deployments}
    for compose in sorted((root / "services").glob("*/compose.y*ml")):
        if compose not in deployed:
            rel = compose.relative_to(root).as_posix()
            g.errors.append((*_GATE, f"B5:{rel}:not_deployed_by_any_stack"))
