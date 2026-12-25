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
    validate_law_files,
    validate_laws,
    validate_world_coupling,
)
from lib.formal.priors import (
    compute_backoff_11th_call_sec,
    load_priors,
    validate_priors,
)
from lib.formal.prove import prove_laws, prove_theorems
from lib.formal.registry import PREDICATES
from lib.formal.verify import VerifyContext, verify_repo
from lib.formal.wiki import render_wiki
from lib.formal.world import (
    WIKI_PATH,
    build_axioms,
    build_world,
)

__all__ = [
    "PREDICATES",
    "WIKI_PATH",
    "VerifyContext",
    "build_axioms",
    "build_world",
    "compute_backoff_11th_call_sec",
    "compute_impact",
    "load_confirmed_laws",
    "load_laws",
    "load_proposals",
    "load_priors",
    "load_ratchet",
    "main",
    "prove_laws",
    "prove_theorems",
    "render_wiki",
    "validate_law_files",
    "validate_laws",
    "validate_priors",
    "validate_world_coupling",
    "verify_repo",
]
