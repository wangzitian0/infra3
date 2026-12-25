"""4-stage formal model & lazy compatibility facade delegating to locked `lib.engine`."""

from __future__ import annotations

import importlib
from typing import Any

_EXPORTS: dict[str, tuple[str, str]] = {
    "COVERED_PLAN_STACKS": ("lib.engine.verify", "COVERED_PLAN_STACKS"),
    "DerivedThresholds": ("lib.engine.derivation", "DerivedThresholds"),
    "Finding": ("lib.engine.verify", "Finding"),
    "PREDICATES": ("lib.engine.registry", "PREDICATES"),
    "RepoIR": ("lib.engine.registry", "RepoIR"),
    "SPECS": ("lib.engine.registry", "SPECS"),
    "StackPlanVerifyResult": ("lib.engine.verify", "StackPlanVerifyResult"),
    "VerifyResult": ("lib.engine.verify", "VerifyResult"),
    "WIKI_PATH": ("lib.engine.paths", "WIKI_PATH"),
    "build_axioms": ("lib.engine.registry", "build_axioms"),
    "build_repo_ir": ("lib.formal.ir", "build_repo_ir"),
    "build_world": ("lib.formal.world", "build_world"),
    "compute_backoff_11th_call_sec": ("lib.engine.derivation", "compute_backoff_11th_call_sec"),
    "compute_impact": ("lib.engine.laws", "compute_impact"),
    "derive_l1_thresholds": ("lib.engine.derivation", "derive_l1_thresholds"),
    "derive_retry_breaker_k": ("lib.engine.derivation", "derive_retry_breaker_k"),
    "derived_min_backup_disk_gib": ("lib.engine.derivation", "derived_min_backup_disk_gib"),
    "derived_operation_bound_sec": ("lib.engine.derivation", "derived_operation_bound_sec"),
    "detect_untracked_ir_literals": ("lib.engine.registry", "detect_untracked_ir_literals"),
    "effective_outage_c_hr": ("lib.engine.derivation", "effective_outage_c_hr"),
    "load_confirmed_laws": ("lib.engine.laws", "load_confirmed_laws"),
    "load_laws": ("lib.engine.laws", "load_laws"),
    "load_priors": ("lib.engine.priors", "load_priors"),
    "load_proposals": ("lib.engine.laws", "load_proposals"),
    "load_ratchet": ("lib.engine.laws", "load_ratchet"),
    "main": ("lib.engine.cli", "main"),
    "prove_laws": ("lib.engine.prove", "prove_laws"),
    "prove_theorems": ("lib.engine.prove", "prove_theorems"),
    "render_wiki": ("lib.engine.wiki", "render_wiki"),
    "validate_law_files": ("lib.engine.laws", "validate_law_files"),
    "validate_laws": ("lib.engine.laws", "validate_laws"),
    "validate_priors": ("lib.engine.priors", "validate_priors"),
    "validate_world_coupling": ("lib.engine.laws", "validate_world_coupling"),
    "verify": ("lib.engine", "verify"),
    "verify_repo": ("lib.engine.verify", "verify_repo"),
    "verify_stack_plan": ("lib.engine.verify", "verify_stack_plan"),
}

__all__ = sorted(_EXPORTS)


def __getattr__(name: str) -> Any:
    target = _EXPORTS.get(name)
    if target is None:
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
    mod_name, attr_name = target
    val = getattr(importlib.import_module(mod_name), attr_name)
    globals()[name] = val
    return val
