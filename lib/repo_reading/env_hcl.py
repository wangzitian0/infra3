"""Partial evaluation of the HCL map expressions the deployment boundaries read (B4, B5).

Pure binding over the python-hcl2 rule tree, no policy. It follows only the forms the stacks use:
object literals (quoted keys included), `local.*`, `merge()`, `for` object expressions over a
static map, conditionals (an undecided condition keeps the keys of both branches), attribute and
index access, string templates, `file()` / `jsondecode()` of the documents it is given. Every
other form evaluates to UNKNOWN, and a caller that needs a key set from an UNKNOWN value must
report an extraction error.
"""

from __future__ import annotations

import posixpath
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Any

__all__ = ["UNKNOWN", "Evaluator", "File", "Obj", "Typed", "rule_name", "rules", "top_blocks"]


class _Unknown:
    def __repr__(self) -> str:
        return "UNKNOWN"


UNKNOWN: Any = _Unknown()
Thunk = Callable[[], Any]


class Obj(dict[str, Thunk]):
    """A map or object with static keys; every value is evaluated on demand."""

    missing: Any = UNKNOWN  # the value of an attribute that is not set


class Typed(Obj):
    """A value of a typed object variable: an optional attribute that is not set is null."""

    missing = None


@dataclass(frozen=True)
class File:
    """The result of `file()`: the path is enough, only `jsondecode` reads a document."""

    path: str


def rule_name(node: Any) -> str:
    return type(node).__name__


def rules(node: Any) -> list[Any]:
    """The child rules of `node`: tokens, absent parts and comments are dropped."""
    return [
        c
        for c in getattr(node, "children", None) or ()
        if getattr(c, "children", None) is not None and rule_name(c) != "NewLineOrCommentRule"
    ]


def _token(node: Any) -> str:
    return str(node.children[0]).strip()


def _has_ellipsis(node: Any) -> bool:
    """Argument expansion and `for` grouping are not modelled."""
    return any(type(c).__name__ == "ELLIPSIS_TOKEN" for c in node.children)


def top_blocks(tree: Any) -> Iterator[tuple[str, dict[str, Any]]]:
    """Yield (block type, {attribute: expression}) for every top-level block of a file."""
    for body in rules(tree):
        for block in rules(body):
            if rule_name(block) != "BlockRule":
                continue
            parts = rules(block)
            attrs = {
                str(a.identifier.serialize()): a.expression
                for inner in parts
                if rule_name(inner) == "BodyRule"
                for a in rules(inner)
                if rule_name(a) == "AttributeRule"
            }
            yield _token(parts[0]), attrs


def _convert(value: Any) -> Any:
    """A JSON value as an evaluator value."""
    if isinstance(value, dict):
        return Obj({str(k): (lambda v=v: _convert(v)) for k, v in value.items()})
    if isinstance(value, list):
        return [_convert(v) for v in value]
    return value


def _join(a: Any, b: Any) -> Any:
    """Both branches of an undecided condition: a key that either branch sets is kept."""
    if a is None and (b is None or isinstance(b, Obj)):
        return b
    if b is None and isinstance(a, Obj):
        return a
    if isinstance(a, Obj) and isinstance(b, Obj):
        out = Obj(a)
        for k, thunk in b.items():
            out[k] = (lambda x=a[k], y=thunk: _join(x(), y())) if k in a else thunk
        return out
    return a if type(a) is type(b) and isinstance(a, str | int) and a == b else UNKNOWN


class Evaluator:
    """Evaluate the expressions of one stack directory.

    `special` maps the serialized text of a `for` expression to its value, for the forms that
    need knowledge the expression alone does not carry. `variables` binds `var.*`, which is
    UNKNOWN without it.
    """

    def __init__(
        self,
        stack: str,
        locals_: dict[str, Any],
        documents: dict[str, Any],
        variables: Obj | None = None,
        root: Path | None = None,
    ) -> None:
        self.documents = documents
        self.root = root
        self.special: Callable[[str], Obj | None] = lambda _text: None
        local_obj = Obj({n: self.lazy(e, {}) for n, e in locals_.items()})
        module_obj = Obj({"module": lambda: stack})
        self._base: dict[str, Thunk] = {"local": lambda: local_obj, "path": lambda: module_obj}
        if variables is not None:
            self._base["var"] = lambda: variables

    def lazy(self, node: Any, scope: dict[str, Thunk]) -> Thunk:
        cache: list[Any] = []

        def thunk() -> Any:
            if not cache:
                cache.append(UNKNOWN)  # a reference cycle resolves to UNKNOWN
                cache[0] = self.eval(node, scope)
            return cache[0]

        return thunk

    def eval(self, node: Any, scope: dict[str, Thunk] | None = None) -> Any:
        handler = _HANDLERS.get(rule_name(node))
        return handler(self, node, scope or {}) if handler else UNKNOWN

    def _term(self, node: Any, scope: dict[str, Thunk]) -> Any:
        parts = rules(node)
        return self.eval(parts[0], scope) if len(parts) == 1 else UNKNOWN

    def _identifier(self, node: Any, scope: dict[str, Thunk]) -> Any:
        name = _token(node)
        thunk = scope.get(name) or self._base.get(name)
        return thunk() if thunk else UNKNOWN

    def _string(self, node: Any, scope: dict[str, Thunk]) -> Any:
        out: list[str] = []
        for part in rules(node):
            child = part.children[0]
            if getattr(child, "children", None) is None:
                out.append(str(child))
                continue
            if rule_name(child) != "InterpolationRule":
                return UNKNOWN
            value = self.eval(rules(child)[0], scope)
            if type(value) not in (str, int):
                return UNKNOWN
            out.append(str(value))
        return "".join(out)

    def _int(self, node: Any, scope: dict[str, Thunk]) -> Any:
        return int(_token(node))

    def _literal(self, node: Any, scope: dict[str, Thunk]) -> Any:
        return {"true": True, "false": False, "null": None}.get(_token(node), UNKNOWN)

    def _object(self, node: Any, scope: dict[str, Thunk]) -> Any:
        out = Obj()
        for elem in rules(node):
            if rule_name(elem) != "ObjectElemRule":
                continue
            key_node = rules(elem.key)[0]
            if rule_name(elem.key) == "ObjectElemKeyRule" and rule_name(key_node) == (
                "IdentifierRule"
            ):
                key: Any = _token(key_node)
            else:
                key = self.eval(key_node, scope)
            if type(key) not in (str, int):
                return UNKNOWN
            out[str(key)] = self.lazy(elem.expression, scope)
        return out

    def _get_attr(self, node: Any, scope: dict[str, Thunk]) -> Any:
        base, attr = rules(node)[:2]
        value = self.eval(base, scope)
        key = _token(rules(attr)[0])
        if not isinstance(value, Obj):
            return UNKNOWN
        return value[key]() if key in value else value.missing

    def _index(self, node: Any, scope: dict[str, Thunk]) -> Any:
        base, index = rules(node)[:2]
        if rule_name(index) != "SqbIndexRule":
            return UNKNOWN
        value, key = self.eval(base, scope), self.eval(rules(index)[0], scope)
        if isinstance(value, Obj) and isinstance(key, str) and key in value:
            return value[key]()
        return UNKNOWN

    def _call(self, node: Any, scope: dict[str, Thunk]) -> Any:
        parts = rules(node)
        name = _token(parts[0])
        arguments = [p for p in parts[1:] if rule_name(p) == "ArgumentsRule"]
        if any(_has_ellipsis(p) for p in arguments):
            return UNKNOWN
        arg_nodes = [a for p in arguments for a in rules(p)]
        if name == "try":
            return self.eval(arg_nodes[0], scope) if arg_nodes else UNKNOWN
        args = [self.eval(a, scope) for a in arg_nodes]
        if name == "tomap" and len(args) == 1 and (args[0] is None or isinstance(args[0], Obj)):
            return args[0]
        if name == "merge" and all(a is None or isinstance(a, Obj) for a in args):
            merged = Obj()
            for a in args:
                merged.update(a or {})
            return merged
        if name == "file" and len(args) == 1 and isinstance(args[0], str):
            return File(posixpath.normpath(args[0]))
        if name == "fileexists" and len(args) == 1 and isinstance(args[0], str):
            if self.root is None:
                return UNKNOWN
            rel = posixpath.normpath(args[0])
            if rel.startswith("..") or posixpath.isabs(rel):
                return UNKNOWN
            return (self.root / rel).is_file()
        if name == "jsondecode" and len(args) == 1 and isinstance(args[0], File):
            doc = self.documents.get(args[0].path)
            return UNKNOWN if doc is None else _convert(doc)
        if name == "keys" and len(args) == 1 and isinstance(args[0], Obj):
            return sorted(args[0])
        if name == "contains" and len(args) == 2 and isinstance(args[0], list):
            return args[1] in args[0] if isinstance(args[1], str) else UNKNOWN
        if name == "lookup" and len(args) == 3 and isinstance(args[0], Obj):
            if isinstance(args[1], str):
                return args[0][args[1]]() if args[1] in args[0] else args[2]
        return UNKNOWN

    def _conditional(self, node: Any, scope: dict[str, Thunk]) -> Any:
        cond, then, other = rules(node)[:3]
        value = self.eval(cond, scope)
        if value is True:
            return self.eval(then, scope)
        if value is False:
            return self.eval(other, scope)
        return _join(self.eval(then, scope), self.eval(other, scope))

    def _binary(self, node: Any, scope: dict[str, Thunk]) -> Any:
        lhs, term = rules(node)[:2]
        operator, rhs = rules(term)[:2]
        op = _token(operator)
        a, b = self.eval(lhs, scope), self.eval(rhs, scope)
        if op == "||":
            return True if a is True or b is True else False if a is b is False else UNKNOWN
        if op == "&&":
            return False if a is False or b is False else True if a is b is True else UNKNOWN
        if op not in ("==", "!=") or a is UNKNOWN or b is UNKNOWN:
            return UNKNOWN
        if a is None or b is None:
            equal = a is b
        elif type(a) in (str, int, bool) and type(b) in (str, int, bool):
            equal = type(a) is type(b) and a == b
        else:
            return UNKNOWN
        return equal if op == "==" else not equal

    def _unary(self, node: Any, scope: dict[str, Thunk]) -> Any:
        if str(node.children[0]).strip() != "!":
            return UNKNOWN
        value = self.eval(rules(node)[0], scope)
        return not value if isinstance(value, bool) else UNKNOWN

    def _for_object(self, node: Any, scope: dict[str, Thunk]) -> Any:
        found = self.special(str(node.serialize()))
        if found is not None:
            return found
        parts = rules(node)
        intro, key_node, value_node = parts[:3]
        if _has_ellipsis(node):
            return UNKNOWN
        *name_nodes, collection = rules(intro)
        names = [_token(n) for n in name_nodes]
        source = self.eval(collection, scope)
        if not isinstance(source, Obj):
            return UNKNOWN
        conditions = [rules(p)[-1] for p in parts[3:] if rule_name(p) == "ForCondRule"]
        out = Obj()
        for k, thunk in source.items():
            bound = dict(scope)
            values = [thunk] if len(names) == 1 else [lambda k=k: k, thunk]
            bound.update(zip(names, values, strict=True))
            if any(self.eval(c, bound) is False for c in conditions):
                continue
            key = self.eval(key_node, bound)
            if not isinstance(key, str):
                return UNKNOWN
            out[key] = self.lazy(value_node, bound)
        return out


_HANDLERS: dict[str, Callable[[Evaluator, Any, dict[str, Thunk]], Any]] = {
    "ExprTermRule": Evaluator._term,
    "IdentifierRule": Evaluator._identifier,
    "StringRule": Evaluator._string,
    "IntLitRule": Evaluator._int,
    "LiteralValueRule": Evaluator._literal,
    "ObjectRule": Evaluator._object,
    "GetAttrExprTermRule": Evaluator._get_attr,
    "IndexExprTermRule": Evaluator._index,
    "FunctionCallRule": Evaluator._call,
    "ConditionalRule": Evaluator._conditional,
    "BinaryOpRule": Evaluator._binary,
    "UnaryOpRule": Evaluator._unary,
    "ForObjectExprRule": Evaluator._for_object,
}
