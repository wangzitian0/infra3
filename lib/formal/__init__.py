"""Modular Z3 legislative solver package for infra3."""

from lib.formal import domains as _domains  # noqa: F401
from lib.formal.cli import main
from lib.formal.deadlocks import simulate_deadlocks
from lib.formal.engine import (
    check_laws,
    check_repo,
    compute_impact,
    load_confirmed_laws,
    load_laws,
    load_proposals,
    load_ratchet,
    validate_clause_coverage,
    validate_law_graph,
    validate_world_coupling,
)
from lib.formal.faults import prove_fault_survival
from lib.formal.priors import (
    PRIORS_PATH,
    compute_backoff_11th_call_sec,
    effective_outage_c_hr,
    load_priors,
    validate_priors,
)
from lib.formal.registry import CLAUSE_SPECS, GATE_B_CHECKS, PREDICATES
from lib.formal.wiki import render_wiki
from lib.formal.world import (
    CODEOWNERS_PATH,
    CONFIRMED_PATH,
    PROPOSALS_PATH,
    RATCHET_PATH,
    WIKI_PILOT_PATH,
    GateAResult,
    GateBResult,
    SymbolicWorld,
    build_world,
    domain_axioms,
)

__all__ = [
    "CLAUSE_SPECS",
    "CODEOWNERS_PATH",
    "CONFIRMED_PATH",
    "GATE_B_CHECKS",
    "PREDICATES",
    "PRIORS_PATH",
    "PROPOSALS_PATH",
    "RATCHET_PATH",
    "WIKI_PILOT_PATH",
    "GateAResult",
    "GateBResult",
    "SymbolicWorld",
    "build_world",
    "check_laws",
    "check_repo",
    "compute_backoff_11th_call_sec",
    "compute_impact",
    "domain_axioms",
    "effective_outage_c_hr",
    "load_confirmed_laws",
    "load_laws",
    "load_proposals",
    "load_priors",
    "load_ratchet",
    "main",
    "prove_fault_survival",
    "render_wiki",
    "simulate_deadlocks",
    "validate_clause_coverage",
    "validate_law_graph",
    "validate_priors",
    "validate_world_coupling",
]
