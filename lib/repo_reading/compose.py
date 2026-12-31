"""The settings that a compose file reads from its stack."""

from __future__ import annotations

import re
from collections.abc import Iterator
from typing import Any

_NAME_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
_COMPOSE_OPERATORS = (":-", ":?", ":+", "-", "?", "+")


def interpolations(text: str) -> Iterator[tuple[str, str, bool]]:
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


def leaves(node: Any) -> Iterator[str]:
    if isinstance(node, str):
        yield node
    elif isinstance(node, dict):
        for v in node.values():
            yield from leaves(v)
    elif isinstance(node, list):
        for v in node:
            yield from leaves(v)


def passed_through(doc: Any) -> set[str]:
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
