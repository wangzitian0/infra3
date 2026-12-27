"""Z3 EnumSorts and relations of the environment-variable graph (World section 8)."""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from typing import Any

import z3

from lib.formal.extractors.env_graph import ENV_EDGE_KINDS, ENV_VAR_KINDS

__all__ = ["ENV_RELATIONS", "EnvSymbols", "EnvUniverse", "env_symbols", "norm_universe"]

EnvUniverse = tuple[tuple[str, ...], tuple[str, ...]]  # (boundary names, variable names)
ENV_RELATIONS = (*((k, 2) for k in ENV_EDGE_KINDS), *((k, 1) for k in ENV_VAR_KINDS))


@dataclass(frozen=True)
class EnvSymbols:
    """The Boundary and EnvVar constants plus one Z3 relation per env edge kind."""

    boundaries: dict[str, Any]
    vars: dict[str, Any]
    rel: dict[str, z3.FuncDeclRef]

    def __getattr__(self, name: str) -> z3.FuncDeclRef:
        """`env.req` is the `env_req` relation; only reached for names that are not fields."""
        if name == "rel":
            raise AttributeError(name)
        try:
            return self.rel[f"env_{name}"]
        except KeyError:
            raise AttributeError(name) from None


_ENV_CACHE: dict[tuple[str, tuple[str, ...], tuple[str, ...]], EnvSymbols] = {}


def norm_universe(universe: EnvUniverse) -> EnvUniverse:
    """EnumSorts need a member, so an empty side becomes the placeholder `_`."""
    bnames, vnames = (tuple(n) or ("_",) for n in universe)
    return bnames, vnames


def env_symbols(prefix: str, universe: EnvUniverse, ctx: z3.Context | None) -> EnvSymbols:
    """Build the env EnumSorts and relations; relation names carry no universe digest."""
    bnames, vnames = norm_universe(universe)
    key = (prefix, bnames, vnames)
    if ctx is None and key in _ENV_CACHE:
        return _ENV_CACHE[key]
    uid = f"{prefix}e{hashlib.sha256(','.join((*bnames, '|', *vnames)).encode()).hexdigest()[:8]}_"
    bsort, bconsts = z3.EnumSort(f"{uid}Boundary", [f"{uid}b_{n}" for n in bnames], ctx=ctx)
    vsort, vconsts = z3.EnumSort(f"{uid}EnvVar", [f"{uid}v_{n}" for n in vnames], ctx=ctx)
    sorts = {2: (bsort, vsort), 1: (vsort,)}
    rel = {
        name: z3.Function(f"{prefix}{name}", *sorts[arity], z3.BoolSort(ctx=ctx))
        for name, arity in ENV_RELATIONS
    }
    out = EnvSymbols(
        dict(zip(bnames, bconsts, strict=True)), dict(zip(vnames, vconsts, strict=True)), rel
    )
    if ctx is None:
        _ENV_CACHE[key] = out
    return out
