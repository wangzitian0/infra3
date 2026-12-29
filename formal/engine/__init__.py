"""Locked formal verification engine and Stage 0 repository hygiene guards."""

from __future__ import annotations

import importlib
from typing import Any

_EXPORTS: dict[str, tuple[str, str]] = {
    "COVERED_PLAN_STACKS": ("formal.engine.verify", "COVERED_PLAN_STACKS"),
    "DerivedThresholds": ("formal.engine.derivation", "DerivedThresholds"),
    "EDGE_KINDS": ("formal.engine.registry", "EDGE_KINDS"),
    "Finding": ("formal.engine.verify", "Finding"),
    "PREDICATES": ("formal.engine.registry", "PREDICATES"),
    "RepoIR": ("formal.engine.registry", "RepoIR"),
    "SPECS": ("formal.engine.registry", "SPECS"),
    "StackPlanVerifyResult": ("formal.engine.verify", "StackPlanVerifyResult"),
    "VerifyResult": ("formal.engine.verify", "VerifyResult"),
    "build_axioms": ("formal.engine.registry", "build_axioms"),
    "compute_backoff_11th_call_sec": ("formal.engine.derivation", "compute_backoff_11th_call_sec"),
    "compute_impact": ("formal.engine.laws", "compute_impact"),
    "derive_l1_thresholds": ("formal.engine.derivation", "derive_l1_thresholds"),
    "derive_retry_breaker_k": ("formal.engine.derivation", "derive_retry_breaker_k"),
    "derived_min_backup_disk_gib": ("formal.engine.derivation", "derived_min_backup_disk_gib"),
    "derived_operation_bound_sec": ("formal.engine.derivation", "derived_operation_bound_sec"),
    "detect_untracked_ir_literals": ("formal.engine.registry", "detect_untracked_ir_literals"),
    "effective_outage_c_hr": ("formal.engine.derivation", "effective_outage_c_hr"),
    "load_confirmed_laws": ("formal.engine.laws", "load_confirmed_laws"),
    "load_laws": ("formal.engine.laws", "load_laws"),
    "load_priors": ("formal.engine.priors", "load_priors"),
    "load_proposals": ("formal.engine.laws", "load_proposals"),
    "load_ratchet": ("formal.engine.laws", "load_ratchet"),
    "main": ("formal.engine.cli", "main"),
    "prove_laws": ("formal.engine.prove", "prove_laws"),
    "prove_theorems": ("formal.engine.prove", "prove_theorems"),
    "record_ir_error": ("formal.engine.registry", "record_ir_error"),
    "render_wiki": ("formal.engine.wiki", "render_wiki"),
    "validate_law_files": ("formal.engine.laws", "validate_law_files"),
    "validate_laws": ("formal.engine.laws", "validate_laws"),
    "validate_priors": ("formal.engine.priors", "validate_priors"),
    "validate_world_coupling": ("formal.engine.laws", "validate_world_coupling"),
    "verify": ("formal.engine.verify", ""),
    "verify_repo": ("formal.engine.verify", "verify_repo"),
    "verify_stack_plan": ("formal.engine.verify", "verify_stack_plan"),
}

__all__ = sorted(_EXPORTS)


def __getattr__(name: str) -> Any:
    target = _EXPORTS.get(name)
    if target is None:
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
    mod_name, attr_name = target
    mod = importlib.import_module(mod_name)
    val = getattr(mod, attr_name) if attr_name else mod
    globals()[name] = val
    return val
