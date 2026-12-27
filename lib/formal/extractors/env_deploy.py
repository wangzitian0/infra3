"""Stage 1 env-var graph, deployment boundaries B4, B5 and B7 (HCL and YAML AST based).

B4 `B4.<stack>`: keys a stack passes as `sdk_env` / `extra_env` against what `modules/stack`
   renders into the Dokploy environment (`rendered_env` keys; `extra_env` is a pass-through).
B5 `B5.<stack>/<app>`: the same keys against the `${VAR}` / `${VAR:?}` references of the app's
   compose file. Only names the compose reads are recorded as produced, because the stack-level
   key set is a union over its apps; what a stack sets that nothing reads is judged at B4.
B7 `B7.<worker>`: Terraform worker bindings against the `env.X` reads of the worker script.

Everything comes from the python-hcl2 rule tree or parsed YAML. The two patterns kept below parse
syntaxes with no parser dependency in this repository (compose interpolation, JS member access).
"""

from __future__ import annotations

import json
import re
from pathlib import Path, PurePosixPath
from typing import Any

import yaml

__all__ = ["add_b4_b5", "add_b7"]

_COMPOSE_REF_RE = re.compile(r"(?<!\$)\$\{([A-Za-z_][A-Za-z0-9_]*)(:?[-?+][^}]*)?\}")
_JS_ENV_RE = re.compile(r"\benv\.([A-Z][A-Z0-9_]*)\b")
_STACK_ENV_ATTRS = ("sdk_env", "extra_env")
_MODULE = "modules/stack"


def _walk(node: Any) -> Any:
    yield node
    for ch in getattr(node, "children", None) or ():
        if hasattr(ch, "children"):
            yield from _walk(ch)


def _literal(rule: Any) -> str:
    """Return the literal text of a StringRule with its interpolations dropped."""
    from hcl2.rules.strings import StringPartRule

    texts = (str(p.serialize()) for p in rule.children if isinstance(p, StringPartRule))
    return "".join(t for t in texts if "${" not in t)


def _env_keys(root: Any, names: tuple[str, ...]) -> tuple[set[str], list[str]]:
    """Return (static keys, literal suffixes of for-expression key templates) under `names`."""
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
        if key not in names:
            continue
        static.update(str(k.serialize()) for k in _walk(value) if isinstance(k, ObjectElemKeyRule))
        for f in _walk(value):
            if isinstance(f, ForObjectExprRule):
                strings = (s for s in _walk(f.key_expr) if type(s).__name__ == "StringRule")
                outer = next(strings, None)
                if outer is not None and (suffix := _literal(outer)):
                    dynamic.append(suffix)
    return static, dynamic


def _strings(root: Any) -> list[str]:
    return [str(s.serialize()).strip('"') for s in _walk(root) if type(s).__name__ == "StringRule"]


def _parse(path: Path) -> Any:
    import hcl2

    return hcl2.parses(path.read_text(encoding="utf-8"))


def _compose_refs(path: Path) -> tuple[set[str], set[str], set[str]]:
    """Return (all referenced variables, required ones, ones with a default) of a compose file."""

    def leaves(node: Any) -> list[str]:
        if isinstance(node, str):
            return [node]
        if isinstance(node, dict):
            return [s for v in node.values() for s in leaves(v)]
        if isinstance(node, list):
            return [s for v in node for s in leaves(v)]
        return []

    refs: set[str] = set()
    req: set[str] = set()
    dflt: set[str] = set()
    for text in leaves(yaml.safe_load(path.read_text(encoding="utf-8"))):
        for name, op in _COMPOSE_REF_RE.findall(text):
            refs.add(name)
            if op.startswith(("?", ":?")):
                req.add(name)
            elif op.startswith((":-", "-")):
                dflt.add(name)
    return refs, req, dflt


def add_b4_b5(g: Any, root: Path) -> None:
    """Add B4 and B5 for every stack that references `services/<app>/compose.yaml`."""
    mod_main = root / _MODULE / "main.tf"
    if not mod_main.is_file():
        return
    rendered, _ = _env_keys(_parse(mod_main), ("rendered_env",))
    names_doc = _read_names(root)
    for main in sorted((root / "stacks").glob("*/*/main.tf")):
        tree = _parse(main)
        stack = main.parent.relative_to(root).as_posix()
        apps = sorted(
            {
                p.parts[1]
                for s in _strings(tree)
                if (p := PurePosixPath(s)).parts[:1] == ("services",)
                and p.name == "compose.yaml"
                and len(p.parts) == 3
            }
        )
        env_name = main.parent.name
        apps = [a for a in apps if f"{a}:{env_name}" in (names_doc.get("instances") or {})]
        if not apps:
            continue
        keys, dyn = _env_keys(tree, _STACK_ENV_ATTRS)
        b4 = f"B4.{stack}"
        g.boundaries.add(b4)
        read: set[str] = set()
        for app in apps:
            cf = root / "services" / app / "compose.yaml"
            refs, req, dflt = _compose_refs(cf)
            read |= refs
            b5 = f"B5.{stack}/{app}"
            g.boundaries.add(b5)
            for v in sorted(refs):
                provided = v in keys or (bool(dyn) and v.endswith(tuple(dyn)))
                if provided:
                    g.add("env_prod", (b5, v), f"{stack}:sdk_env/extra_env")
                if provided or v not in dflt:  # an unset `${V:-default}` is the default
                    g.add("env_cons", (b5, v), f"{cf.relative_to(root)}")
                if v in req:
                    g.add("env_req", (b5, v), f"{cf.relative_to(root)}:${{{v}:?}}")
        for v in sorted(keys):
            g.add("env_prod", (b4, v), f"{stack}:{v}")
            g.add("env_plain", (v,), f"{stack}: set in the Dokploy plain-text environment")
        for v in sorted(rendered | (keys & read)):
            g.add("env_cons", (b4, v), f"{_MODULE}:rendered_env")
        for v in sorted(read):  # for-expression keys cover the names that end in their literal
            if v not in keys and dyn and v.endswith(tuple(dyn)):
                g.add("env_prod", (b4, v), f"{stack}:dynamic key template")
                g.add("env_cons", (b4, v), f"{_MODULE}:rendered_env")


def _read_names(root: Path) -> dict[str, Any]:
    try:
        doc = json.loads((root / "names.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return doc if isinstance(doc, dict) else {}


def add_b7(g: Any, root: Path) -> None:
    """Add one B7 boundary per `cloudflare_workers_script` and the script it embeds."""
    from lib.formal.parsers import extract_hcl_resources, hcl_unquote

    for tf in sorted((root / "stacks").glob("*/*.tf")):
        items, _dups, err = extract_hcl_resources(tf, frozenset({"cloudflare_workers_script"}))
        if err:
            g.errors.append(("R-013", "V-M2-05", f"B7:{err}"))
        for _rtype, rname, body in items:
            content = str(body.get("content") or "")
            i = content.find("services/")
            script = content[i : content.find(".js", i) + 3] if i >= 0 else ""
            js = root / script
            if not script or not js.is_file():
                g.errors.append(("R-013", "V-M2-05", f"B7:{rname}:script_not_found:{script!r}"))
                continue
            b7 = f"B7.{rname}"
            g.boundaries.add(b7)
            for b in body.get("bindings") or ():
                if isinstance(b, dict) and b.get("name"):
                    g.add("env_prod", (b7, str(hcl_unquote(b["name"]))), f"{tf.name}:binding")
            for v in sorted(set(_JS_ENV_RE.findall(js.read_text(encoding="utf-8")))):
                g.add("env_cons", (b7, v), f"{script}:env.{v}")
