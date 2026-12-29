"""Public entry point for per-stack OpenTofu `tofu show -json` plan IR extraction."""

from __future__ import annotations

from typing import Any

from formal.model.extractors.plan_stacks import (
    extract_10_base_plan_ir,
    extract_dokploy_module_plan_ir,
    extract_foundation_plan_ir,
    extract_secrets_plan_ir,
)
from formal.model.ir_inventory import RepoIR
from lib.ssot import REPO_ROOT

__all__ = ["extract_stack_plan_ir"]


def extract_stack_plan_ir(
    ir: RepoIR, norm_stack: str, plan_json: dict[str, Any], facts: dict[str, Any]
) -> None:
    """Populate `ir` from a single covered stack's `tofu show -json` plan."""
    if norm_stack == "stacks/00-foundation":
        extract_foundation_plan_ir(ir, plan_json, facts)
    elif norm_stack == "stacks/15-secrets/prod":
        extract_secrets_plan_ir(ir, plan_json, facts)
    elif norm_stack == "stacks/10-base":
        extract_10_base_plan_ir(ir, plan_json, root=REPO_ROOT)
    else:
        extract_dokploy_module_plan_ir(ir, norm_stack, plan_json, facts)
