"""4-stage formal engine: RepoIR -> Z3 axioms/specs -> prover/verifier -> certificates."""

from lib.formal import axioms as _axioms  # noqa: F401
from lib.formal import domains as _domains  # noqa: F401
from lib.formal import specs as _specs  # noqa: F401
from lib.formal.cli import main
from lib.formal.derivation import (
    DerivedThresholds,
    compute_backoff_11th_call_sec,
    derive_l1_thresholds,
    derive_retry_breaker_k,
    derived_min_backup_disk_gib,
    derived_operation_bound_sec,
    effective_outage_c_hr,
)
from lib.formal.ir import RepoIR, build_repo_ir
from lib.formal.ir_inventory import DEFAULT_MAX_ASSUMED_FACTS, detect_untracked_ir_literals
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
from lib.formal.plan_verify import COVERED_PLAN_STACKS, StackPlanVerifyResult, verify_stack_plan
from lib.formal.priors import load_priors, validate_priors
from lib.formal.prove import prove_laws, prove_theorems
from lib.formal.registry import PREDICATES, SPECS, build_axioms
from lib.formal.verify import Finding, VerifyResult, verify_repo
from lib.formal.wiki import render_wiki
from lib.formal.world import WIKI_PATH, build_world

__all__ = [
    "COVERED_PLAN_STACKS",
    "DEFAULT_MAX_ASSUMED_FACTS",
    "DerivedThresholds",
    "Finding",
    "PREDICATES",
    "RepoIR",
    "SPECS",
    "StackPlanVerifyResult",
    "VerifyResult",
    "WIKI_PATH",
    "build_axioms",
    "build_repo_ir",
    "build_world",
    "compute_backoff_11th_call_sec",
    "compute_impact",
    "derive_l1_thresholds",
    "derive_retry_breaker_k",
    "derived_min_backup_disk_gib",
    "derived_operation_bound_sec",
    "detect_untracked_ir_literals",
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
    "validate_law_files",
    "validate_laws",
    "validate_priors",
    "validate_world_coupling",
    "verify_repo",
    "verify_stack_plan",
]
