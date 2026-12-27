"""Z3 EnumSorts and relations of the environment-variable graph (World section 8)."""

from __future__ import annotations

import hashlib
from typing import Any

import z3

__all__ = ["ENV_FIELD_NAMES", "ENV_RELATIONS", "EnvUniverse", "env_symbols", "norm_universe"]

_ENV_CACHE: dict[tuple[str, tuple[str, ...], tuple[str, ...]], dict[str, Any]] = {}
EnvUniverse = tuple[tuple[str, ...], tuple[str, ...]]  # (boundary names, variable names)
ENV_RELATIONS = (
    ("env_prod", 2),
    ("env_cons", 2),
    ("env_req", 2),
    ("env_sens", 1),
    ("env_plain", 1),
)
ENV_FIELD_NAMES = frozenset(
    {
        "env_boundaries",
        "env_vars",
        *(name for name, _ in ENV_RELATIONS),
    }
)


def norm_universe(universe: EnvUniverse) -> EnvUniverse:
    """EnumSorts need a member, so an empty side becomes the placeholder `_`."""
    bnames, vnames = (tuple(n) or ("_",) for n in universe)
    return bnames, vnames


def env_symbols(prefix: str, universe: EnvUniverse, ctx: z3.Context | None) -> dict[str, Any]:
    """Build the env EnumSorts and relations; relation names carry no universe digest."""
    bnames, vnames = norm_universe(universe)
    key = (prefix, bnames, vnames)
    if ctx is None and key in _ENV_CACHE:
        return _ENV_CACHE[key]
    uid = f"{prefix}e{hashlib.sha256(','.join((*bnames, '|', *vnames)).encode()).hexdigest()[:8]}_"
    bsort, bconsts = z3.EnumSort(f"{uid}Boundary", [f"{uid}b_{n}" for n in bnames], ctx=ctx)
    vsort, vconsts = z3.EnumSort(f"{uid}EnvVar", [f"{uid}v_{n}" for n in vnames], ctx=ctx)
    sorts = {2: (bsort, vsort), 1: (vsort,)}
    out: dict[str, Any] = {
        "env_boundaries": dict(zip(bnames, bconsts, strict=True)),
        "env_vars": dict(zip(vnames, vconsts, strict=True)),
    }
    for name, arity in ENV_RELATIONS:
        out[name] = z3.Function(f"{prefix}{name}", *sorts[arity], z3.BoolSort(ctx=ctx))
    if ctx is None:
        _ENV_CACHE[key] = out
    return out
