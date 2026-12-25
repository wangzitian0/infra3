"""3-pillar formal engine: Premises (priors/world/parsers), Engine (prove/verify), and Goals."""

from lib.formal import checks as _checks  # noqa: F401
from lib.formal import models as _models  # noqa: F401
from lib.formal.cli import main
from lib.formal.laws import (
    compute_impact,
    load_confirmed_laws,
    load_laws,
    load_proposals,
    load_ratchet,
    validate_clause_coverage,
    validate_law_files,
    validate_laws,
    validate_world_coupling,
)
from lib.formal.priors import (
    PRIORS_PATH,
    compute_backoff_11th_call_sec,
    effective_outage_c_hr,
    load_priors,
    validate_priors,
)
from lib.formal.prove import ProofResult, prove_laws, prove_theorems
from lib.formal.registry import CHECKS, CLAUSES, PREDICATES
from lib.formal.verify import Finding, VerifyContext, VerifyResult, verify_repo
from lib.formal.wiki import render_wiki
from lib.formal.world import (
    CODEOWNERS_PATH,
    CONFIRMED_PATH,
    PROPOSALS_PATH,
    RATCHET_PATH,
    WIKI_PATH,
    World,
    build_axioms,
    build_world,
)

__all__ = [
    "CHECKS",
    "CLAUSES",
    "CODEOWNERS_PATH",
    "CONFIRMED_PATH",
    "PREDICATES",
    "PRIORS_PATH",
    "PROPOSALS_PATH",
    "RATCHET_PATH",
    "WIKI_PATH",
    "Finding",
    "ProofResult",
    "VerifyContext",
    "VerifyResult",
    "World",
    "build_axioms",
    "build_world",
    "compute_backoff_11th_call_sec",
    "compute_impact",
    "effective_outage_c_hr",
    "load_confirmed_laws",
    "load_laws",
    "load_proposals",
    "load_priors",
    "load_ratchet",
    "main",
    "prove_laws",
    "prove_theorems",
    "render_wiki",
    "validate_clause_coverage",
    "validate_law_files",
    "validate_laws",
    "validate_priors",
    "validate_world_coupling",
    "verify_repo",
]
