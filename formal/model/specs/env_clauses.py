"""Z3 clauses over the environment-variable graph (World section 8), shared by R-013 and R-015.

Every clause is quantified over the Boundary and EnvVar EnumSorts, so the clause text (and its
pin in formal/pinned/ratchet.yaml) does not change when a variable is added. The extractors bind the
relations; a violation names the boundary and variable in the unsat core.
"""

from __future__ import annotations

import z3

from formal.model.world import World

__all__ = ["env_contract_clauses", "env_secret_clauses"]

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


def env_contract_clauses(w: World) -> list[Clause]:
    e, (b, v) = w.env, _bv(w)
    return [
        # I2: a produced variable is consumed,
        # unless formal/pinned/env_contract.yaml declares why not.
        (
            "V-M2-01",
            "env_producer_has_consumer",
            z3.ForAll([b, v], z3.Implies(e.prod(b, v), z3.Or(e.cons(b, v), e.allow(b, v)))),
        ),
        # I2 (degraded features): an optional consumer with no producer must be declared too.
        (
            "V-M2-01",
            "env_optional_consumer_declared",
            z3.ForAll(
                [b, v],
                z3.Implies(
                    z3.And(e.cons(b, v), z3.Not(e.prod(b, v)), z3.Not(e.req(b, v))),
                    e.allow(b, v),
                ),
            ),
        ),
        # I5: no variable is read with a silent fallback to another name or to the empty string.
        ("V-M2-01", "env_no_silent_fallback", z3.ForAll([v], z3.Not(e.fallback(v)))),
        # I6: a banned alias name appears on no boundary (one canonical name per meaning).
        (
            "V-M2-01",
            "env_no_alias_names",
            z3.ForAll(
                [b, v],
                z3.Implies(e.alias(v), z3.Not(z3.Or(e.prod(b, v), e.cons(b, v)))),
            ),
        ),
    ]
