"""Z3 clauses over the environment-variable graph (World.env), quantified over its EnumSorts.

Quantified clauses keep the clause text (and its pin in laws/ratchet.yaml) independent of the
variable universe: adding a variable never moves a pin. The extractors bind the relations; a
violation names the boundary and variable in the unsat core.
"""

from __future__ import annotations

import z3

from lib.formal.world import World

__all__ = ["env_secret_clauses"]

Clause = tuple[str, str, z3.BoolRef]


def _bv(w: World) -> tuple[z3.ExprRef, z3.ExprRef]:
    return z3.Const("b", w.env.prod.domain(0)), z3.Const("v", w.env.prod.domain(1))


def env_secret_clauses(w: World) -> list[Clause]:
    e, (b, v) = w.env, _bv(w)
    return [
        # I1 (and I4): a consumer that cannot run without v needs a producer of v. A job that
        # references a secret outside its own GitHub Environment is a `B1.<env>` boundary with
        # no producer for it, and a job without `environment:` is `B1.<repo_unscoped>`, which
        # has no producer at all.
        (
            "V-M2-05",
            "env_required_is_provided",
            z3.ForAll([b, v], z3.Implies(e.req(b, v), e.prod(b, v))),
        ),
        # I3: a sensitive variable never travels through the plain-text environment channel.
        (
            "V-M2-01",
            "env_sensitive_not_plain",
            z3.ForAll([v], z3.Not(z3.And(e.sens(v), e.plain(v)))),
        ),
    ]
