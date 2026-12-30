"""Stage 1 env-var graph, deployment boundaries B4, B5 and B7 (HCL and YAML AST based).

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
B7 `B7.<worker>`: Terraform worker bindings against the `env` reads of the worker script.

Extraction fails closed: an unmodelled env map, a module without `rendered_env` or whose
`dokploy_compose` does not use it, a `dokploy_compose` written directly in a stack, an unreadable
names.json or a compose file that no stack deploys is an error, never an empty boundary. One
`for` key expression is modelled (the `*_CONTAINER` keys, resolved against the instance
containers in names.json); any other `for` key template under an env map is an error.

Known limits: a branch of an undecided condition counts, and so does a value the evaluator
cannot decide (`try(x, null)` with `x` absent is one); a nested compose reference is not
required; a JS read through an alias of `env` or a destructured parameter is not seen, and
`env.X` written in a JS comment counts as a read.

The patterns kept below parse syntaxes with no parser dependency in this repository (compose
interpolation, JS access to `env`).
"""

from __future__ import annotations

import json
import posixpath
import re
from collections import Counter
from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from typing import Any

from formal.model.extractors.env_hcl import (
    UNKNOWN,
    Evaluator,
    File,
    Obj,
    Typed,
    top_blocks,
)
from lib.ssot import load_yaml_text

__all__ = ["add_b4_b5", "add_b7"]

_NAME_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
_COMPOSE_OPERATORS = (":-", ":?", ":+", "-", "?", "+")
_JS_MEMBER_RE = re.compile(r"\benv\??\.([A-Z][A-Z0-9_]*)\b")
_JS_SUBSCRIPT_RE = re.compile(r"\benv\s*(?:\?\.)?\s*\[([^\]]*)\]")
_JS_LITERAL_RE = re.compile(r"""\s*(["'`])([A-Za-z_][A-Za-z0-9_]*)\1\s*""")
_JS_DESTRUCTURE_END_RE = re.compile(r"\}\s*=\s*env\b(?![\w$.\[(?])")
_JS_DESTRUCTURE_RE = re.compile(r"\{([^{}]*)\}\s*=\s*env\b(?![\w$.\[(?])")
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
    """Every directory under `stacks/` with a `compose_stacks` argument, at any depth."""
    by_dir: dict[Path, list[Path]] = {}
    for tf in sorted((root / "stacks").rglob("*.tf")):
        if ".terraform" not in tf.parts:
            by_dir.setdefault(tf.parent, []).append(tf)
    for directory, files in by_dir.items():
        if any("compose_stacks" in f.read_text(encoding="utf-8") for f in files):
            yield directory.relative_to(root).as_posix(), files


def _locals(blocks: Iterable[tuple[str, dict[str, Any]]]) -> dict[str, Any]:
    return {n: e for kind, attrs in blocks if kind == "locals" for n, e in attrs.items()}


def _read_module(root: Path, path: str) -> _Module | None:
    """The stack module at `path`, or None without a `rendered_env` local."""
    from formal.model.parsers import extract_hcl_resources

    main = root / path / "main.tf"
    if not main.is_file():
        return None
    tree = _parse(main)
    locals_ = _locals(top_blocks(tree))
    if "rendered_env" not in locals_:
        return None
    keys, _ = _env_keys(tree, ("rendered_env",))
    composes, _dups, _err = extract_hcl_resources(main, frozenset({"dokploy_compose"}))
    return _Module(
        path=path,
        named=frozenset(keys),
        merges_extra=".extra_env" in str(locals_["rendered_env"].serialize()),
        env_is_rendered=bool(composes) and all(b.get("env") == _MODULE_ENV for *_, b in composes),
        locals_=locals_,
    )


def _delivered(module: _Module, key: str, entry: Obj) -> frozenset[str] | None:
    """Evaluate `local.rendered_env[key]` of the module: the keys that get a value."""
    variables = Obj({"compose_stacks": lambda: Obj({key: lambda: entry})})
    ev = Evaluator(module.path, module.locals_, {}, variables)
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
        if kind != "module" or "compose_stacks" not in attrs:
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
        entries = ev.eval(attrs["compose_stacks"])
        if not isinstance(entries, Obj):
            errors.append("unmodelled_compose_stacks")
            continue
        for key, entry in sorted(entries.items()):
            dep = _deployment(root, key, entry(), ev, names_doc, module, errors)
            if dep is not None:
                out.append(dep)
    return out


def _interpolations(text: str) -> Iterator[tuple[str, str, bool]]:
    """Yield (name, operator, nested) for every compose interpolation in `text`.

    `$$` is a literal `$`; `$VAR`, `${VAR}` and `${VAR<op>word}` read VAR, and `word` is
    interpolated too.
    """
    i, depth = 0, 0
    while i < len(text):
        if text.startswith("$$", i):
            i += 2
            continue
        if text[i] == "$":
            braced = text.startswith("${", i)
            m = _NAME_RE.match(text, i + (2 if braced else 1))
            if m:
                i = m.end()
                op = ""
                if braced:
                    op = next((o for o in _COMPOSE_OPERATORS if text.startswith(o, i)), "")
                    i += len(op)
                yield m.group(), op, depth > 0
                if op:
                    depth += 1
                elif braced and text.startswith("}", i):
                    i += 1
                continue
        elif text[i] == "}" and depth:
            depth -= 1
        i += 1


def _leaves(node: Any) -> Iterator[str]:
    if isinstance(node, str):
        yield node
    elif isinstance(node, dict):
        for v in node.values():
            yield from _leaves(v)
    elif isinstance(node, list):
        for v in node:
            yield from _leaves(v)


def _passed_through(doc: Any) -> set[str]:
    """`KEY:` and `- KEY` entries of a service `environment` read KEY from the stack."""
    out: set[str] = set()
    services = doc.get("services") if isinstance(doc, dict) else None
    for service in (services or {}).values():
        env = service.get("environment") if isinstance(service, dict) else None
        if isinstance(env, dict):
            out |= {str(k) for k, v in env.items() if v is None}
        elif isinstance(env, list):
            out |= {e for e in env if isinstance(e, str) and "=" not in e}
    return out


def _words(node: Any) -> Iterator[str]:
    """Every identifier in the keys and string values of a parsed compose file."""
    if isinstance(node, str):
        yield from _NAME_RE.findall(node)
    elif isinstance(node, dict):
        for key, value in node.items():
            yield from _words(str(key))
            yield from _words(value)
    elif isinstance(node, list):
        for value in node:
            yield from _words(value)


@lru_cache(maxsize=64)
def _compose_info(
    text: str,
) -> tuple[frozenset[str], frozenset[str], frozenset[str], tuple[str, ...]]:
    """Parse compose YAML once: (all read vars, required, always-defaulted, sorted words)."""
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
        tuple(sorted(set(_words(doc)))),
    )


def _compose_refs(path: Path) -> tuple[set[str], set[str], set[str]]:
    """Return (all read variables, required ones, ones with a default at every use)."""
    refs, req, dflt, _words_tuple = _compose_info(path.read_text(encoding="utf-8"))
    return set(refs), set(req), set(dflt)


def _add_stack(g: Any, root: Path, stack: str, deployments: list[_Deployment]) -> None:
    b4 = f"B4.{stack}"
    g.boundaries.add(b4)
    uses = Counter(d.compose for d in deployments)
    consumed: set[str] = set()
    containers: set[str] = set()
    for d in deployments:
        b5 = f"B5.{stack}/{d.compose.parent.name if uses[d.compose] == 1 else d.key}"
        g.boundaries.add(b5)
        refs, req, dflt, words = _compose_info(d.compose.read_text(encoding="utf-8"))
        rel = d.compose.relative_to(root).as_posix()
        for name in words:
            g.mentions.setdefault((name, b5), rel)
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
    from formal.model.parsers import extract_hcl_resources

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


def _js_env_reads(text: str) -> tuple[set[str], list[str]]:
    """Return (names read from `env`, forms whose names cannot be known)."""
    names = set(_JS_MEMBER_RE.findall(text))
    errors: list[str] = []
    for inner in _JS_SUBSCRIPT_RE.findall(text):
        literal = _JS_LITERAL_RE.fullmatch(inner)
        if literal:
            names.add(literal.group(2))
        else:
            errors.append(f"dynamic_env_read:env[{inner.strip()[:40]}]")
    patterns = _JS_DESTRUCTURE_RE.findall(text)
    if len(patterns) != len(_JS_DESTRUCTURE_END_RE.findall(text)):
        errors.append("unmodelled_env_destructuring")
    for pattern in patterns:
        for part in filter(None, (p.strip() for p in pattern.split(","))):
            name = re.split(r"[:=]", part, maxsplit=1)[0].strip().strip("'\"")
            if name.startswith("..."):
                errors.append("env_rest_element")
            else:
                names.add(name)
    return names, errors


def add_b7(g: Any, root: Path) -> None:
    """Add one B7 boundary per `cloudflare_workers_script` and the script it embeds."""
    from formal.model.parsers import extract_hcl_resources, hcl_unquote

    for tf in sorted((root / "stacks").rglob("*.tf")):
        if ".terraform" in tf.parts:
            continue
        items, _dups, err = extract_hcl_resources(tf, frozenset({"cloudflare_workers_script"}))
        if err:
            g.errors.append((*_GATE, f"B7:{err}"))
        for _rtype, rname, body in items:
            content = str(body.get("content") or "")
            i = content.find("services/")
            script = content[i : content.find(".js", i) + 3] if i >= 0 else ""
            js = root / script
            if not script or not js.is_file():
                g.errors.append((*_GATE, f"B7:{rname}:script_not_found:{script!r}"))
                continue
            b7 = f"B7.{rname}"
            g.boundaries.add(b7)
            for b in body.get("bindings") or ():
                if isinstance(b, dict) and b.get("name"):
                    g.add("env_prod", (b7, str(hcl_unquote(b["name"]))), f"{tf.name}:binding")
            reads, unknown = _js_env_reads(js.read_text(encoding="utf-8"))
            g.errors.extend((*_GATE, f"B7:{rname}:{e}") for e in unknown)
            for v in sorted(reads):
                g.add("env_cons", (b7, v), f"{script}:env.{v}")
