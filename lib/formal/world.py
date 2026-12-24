"""Symbolic world schema, Z3 axioms, and shared dataclasses for infra3 formal checks."""

from __future__ import annotations

from dataclasses import dataclass, field, fields
from pathlib import Path
from typing import Any, Callable, Literal

import z3

from lib.ssot import REPO_ROOT, compute_disk_summary, compute_ram_summary, load_facts

CONFIRMED_PATH = REPO_ROOT / "laws" / "confirmed.yaml"
PROPOSALS_PATH = REPO_ROOT / "laws" / "proposals.yaml"
RATCHET_PATH = REPO_ROOT / "laws" / "ratchet.yaml"
WIKI_PILOT_PATH = REPO_ROOT / "docs" / "wiki" / "Requirements-Pilot.md"
CODEOWNERS_PATH = REPO_ROOT / ".github" / "CODEOWNERS"

VALID_STATUSES = frozenset({"Proposal", "Confirmed", "Deprecated-Pending", "Deprecated"})
DOWNTIME_MIN_SAVED_TENTHS_HR = 44  # 4.4 hours/year (10% of 43.8h budget)
OP_UNSEAL_MAX_CALLS_PER_HR = 10
OP_MAX_DAILY_CALLS = 200

GateBStatus = Literal["PASS", "PENDING", "FAIL"]
ClauseSurface = Literal["repo_ast", "live_probe", "policy_axiom"]


@dataclass(frozen=True)
class ClauseSpec:
    """Explicit mapping from a 1-indexed law clause to its verification surface."""

    clause: int
    surface: ClauseSurface
    deliver_at: str | None = None


@dataclass(frozen=True)
class GateBFinding:
    """Tri-state Gate B result: FAIL always blocks; PENDING blocks once gate is ratcheted."""

    status: GateBStatus
    detail: str
    gate: str | None = None


@dataclass(frozen=True)
class SymbolicWorld:
    """Symbolic infrastructure state shared by Gate A law predicates."""

    # R-001 sovereignty & owner self-override
    owner_creds_on_servers: z3.BoolRef
    ai_holds_infra_custody: z3.BoolRef
    bot_holds_ai_or_prod_creds: z3.BoolRef
    prod_and_laws_require_owner_approval: z3.BoolRef
    ruleset_requires_codeowner: z3.BoolRef
    owner_in_bypass_actors: z3.BoolRef
    owner_can_self_merge: z3.BoolRef

    # R-003 downtime budget rule (43.8h/yr budget, >=4.4h saved)
    mitigation_has_cost: z3.BoolRef
    mitigation_downtime_only: z3.BoolRef
    mitigation_saved_tenths_hr: z3.ArithRef

    # R-004, R-005 & R-010 dual rescue doors, non-IaC rescue base, zero inbound WAN
    inbound_wan_port_count: z3.ArithRef
    pool_outbound_tcp25_allowed: z3.BoolRef
    host_outbound_cf: z3.BoolRef
    host_outbound_ts: z3.BoolRef
    cf_up: z3.BoolRef
    ts_up: z3.BoolRef
    gw_up: z3.BoolRef
    rescue_via_cf: z3.BoolRef
    rescue_via_ts: z3.BoolRef
    external_reachability_any: z3.BoolRef
    rescue_managed_by_iac: z3.BoolRef
    iac_token_scoped_to_pool: z3.BoolRef
    host_change_has_rollback_timer: z3.BoolRef

    # R-007 deprecated pool CI runner
    pool_ci_runner_present: z3.BoolRef

    # R-011 multi-hop network & credential isolation
    non_gw_ipfilter_enabled: z3.BoolRef
    gw_outer_ipfilter_enabled: z3.BoolRef
    pool_to_home_lan: z3.BoolRef
    nonprod_to_prod: z3.BoolRef
    nonprod_to_prod_s3: z3.BoolRef
    nonprod_to_ctrl: z3.BoolRef
    bot_to_nonprod: z3.BoolRef
    bot_to_ctrl: z3.BoolRef
    bot_to_prod: z3.BoolRef
    bot_to_prod_s3: z3.BoolRef
    ctrl_to_prod_unauthed: z3.BoolRef
    pool_reaches_home_lan_multihop: z3.BoolRef
    nonprod_reaches_prod_multihop: z3.BoolRef
    nonprod_reaches_prod_s3_multihop: z3.BoolRef
    bot_reaches_prod_multihop: z3.BoolRef
    bot_reaches_prod_s3_multihop: z3.BoolRef
    bot_reaches_openbao_or_dokploy_multihop: z3.BoolRef
    nonprod_or_bot_token_reads_prod_or_legacy: z3.BoolRef

    # R-012 SSOT & private DNS
    single_editable_facts_source: z3.BoolRef
    derived_files_parity_checked: z3.BoolRef
    names_bijective: z3.BoolRef
    internal_dns_public_records: z3.ArithRef

    # R-013 & R-014 secrets, no Connect, and 1Password quota protection
    connect_server_deployed: z3.BoolRef
    runtime_op_qps: z3.ArithRef
    unseal_waits_for_wan: z3.BoolRef
    unseal_exponential_backoff: z3.BoolRef
    unseal_calls_per_hour: z3.ArithRef
    daily_op_calls: z3.ArithRef
    secrets_tmpfs_only: z3.BoolRef

    # R-017 public repo locks & minimal human trust root
    collaborators_only_pr: z3.BoolRef
    external_wf_approval_required: z3.BoolRef
    public_hygiene_clean: z3.BoolRef
    actions_sha_pinned: z3.BoolRef
    codeowners_locks_workflows: z3.BoolRef
    codeowners_locks_laws: z3.BoolRef
    codeowners_locks_judges: z3.BoolRef
    codeowners_locks_prod_and_foundation: z3.BoolRef
    ai_can_weaken_own_gate: z3.BoolRef

    # R-018 single .iac promotion pointer
    main_merge_mutates_prod: z3.BoolRef
    single_iac_pointer: z3.BoolRef
    unapproved_main_facts_read: z3.BoolRef
    prod_requires_dual_owner_approval: z3.BoolRef

    # R-026 single-layer dynamic overcommit & capacity bounds (constants read from facts.yaml)
    host_usable_ram_gb: z3.ArithRef
    host_cluster_vcpu: z3.ArithRef
    max_vm_vcpu: z3.ArithRef
    prod_cpu_weight: z3.ArithRef
    nonprod_cpu_weight: z3.ArithRef
    net_gw_balloon: z3.BoolRef
    net_gw_swap_gb: z3.ArithRef
    data_ctrl_balloon: z3.BoolRef
    data_db_container_swap: z3.BoolRef
    burst_balloon: z3.BoolRef
    burst_swap_gb: z3.ArithRef
    burst_container_dynamic_overcommit: z3.BoolRef
    host_reserved_ram_gb: z3.ArithRef
    total_min_ram_gb: z3.ArithRef
    total_max_ram_gb: z3.ArithRef
    total_disk_gib: z3.ArithRef
    thin_pool_gib: z3.ArithRef
    thin_pool_max_pct: z3.ArithRef
    all_disks_discard_enabled: z3.BoolRef

    # R-028 proposal: untrusted cross-site VPS one-way WireGuard
    wg_home_initiated_only: z3.BoolRef
    vps_initiates_to_home_or_ctrl: z3.BoolRef


def build_world(prefix: str = "") -> SymbolicWorld:
    """Instantiate every Z3 symbol directly from SymbolicWorld dataclass fields."""
    kwargs: dict[str, Any] = {}
    for f in fields(SymbolicWorld):
        ftype = f.type
        sym_name = f"{prefix}{f.name}"
        if ftype is z3.BoolRef or ftype == "z3.BoolRef":
            kwargs[f.name] = z3.Bool(sym_name)
        elif ftype is z3.ArithRef or ftype == "z3.ArithRef":
            kwargs[f.name] = z3.Int(sym_name)
        else:
            raise TypeError(f"Unsupported SymbolicWorld field type for {f.name}: {ftype!r}")
    return SymbolicWorld(**kwargs)


def domain_axioms(
    w: SymbolicWorld,
    facts: dict[str, Any] | None = None,
) -> list[z3.BoolRef]:
    """Physical and platform semantics derived from facts.yaml."""
    ref_facts = facts if facts is not None else load_facts()
    ram = compute_ram_summary(ref_facts)
    disk = compute_disk_summary(ref_facts)
    return [
        w.mitigation_saved_tenths_hr >= 0,
        w.inbound_wan_port_count >= 0,
        w.internal_dns_public_records >= 0,
        w.runtime_op_qps >= 0,
        w.unseal_calls_per_hour >= 0,
        w.daily_op_calls >= 0,
        w.host_usable_ram_gb == ram["usable_ram_gb"],
        w.host_cluster_vcpu == ram["cluster_vcpu_limit"],
        w.thin_pool_max_pct == disk["thin_pool_max_pct"],
        w.max_vm_vcpu >= 1,
        w.prod_cpu_weight >= 1,
        w.nonprod_cpu_weight >= 1,
        w.net_gw_swap_gb >= 0,
        w.burst_swap_gb >= 0,
        w.host_reserved_ram_gb >= 1,
        w.total_min_ram_gb >= 0,
        w.total_min_ram_gb <= w.total_max_ram_gb,
        w.total_disk_gib >= 0,
        w.thin_pool_gib >= 1,
        # Owner self-merge succeeds unless CODEOWNERS review is required without bypass.
        w.owner_can_self_merge
        == z3.Or(z3.Not(w.ruleset_requires_codeowner), w.owner_in_bypass_actors),
        # Rescue channels are independent of the pool gateway.
        w.rescue_via_cf == z3.Or(w.inbound_wan_port_count > 0, z3.And(w.host_outbound_cf, w.cf_up)),
        w.rescue_via_ts == z3.Or(w.inbound_wan_port_count > 0, z3.And(w.host_outbound_ts, w.ts_up)),
        w.external_reachability_any
        == z3.Or(w.inbound_wan_port_count > 0, w.rescue_via_cf, w.rescue_via_ts),
        # Multi-hop reachability closure across roles.
        w.pool_reaches_home_lan_multihop
        == z3.Or(
            w.pool_to_home_lan,
            z3.Not(w.non_gw_ipfilter_enabled),
            z3.Not(w.gw_outer_ipfilter_enabled),
        ),
        w.nonprod_reaches_prod_multihop
        == z3.Or(w.nonprod_to_prod, z3.And(w.nonprod_to_ctrl, w.ctrl_to_prod_unauthed)),
        w.nonprod_reaches_prod_s3_multihop == z3.Or(w.nonprod_to_prod_s3, w.nonprod_to_prod),
        w.bot_reaches_prod_multihop
        == z3.Or(
            w.bot_to_prod,
            z3.And(w.bot_to_nonprod, w.nonprod_reaches_prod_multihop),
            z3.And(w.bot_to_ctrl, w.ctrl_to_prod_unauthed),
        ),
        w.bot_reaches_prod_s3_multihop
        == z3.Or(
            w.bot_to_prod_s3,
            w.bot_to_prod,
            z3.And(w.bot_to_nonprod, w.nonprod_reaches_prod_s3_multihop),
        ),
        w.bot_reaches_openbao_or_dokploy_multihop
        == z3.Or(w.bot_to_ctrl, z3.And(w.bot_to_nonprod, w.nonprod_to_ctrl)),
        # AI can weaken its own gate if any link of the human trust root is unlocked.
        w.ai_can_weaken_own_gate
        == z3.Not(
            z3.And(
                w.codeowners_locks_workflows,
                w.codeowners_locks_laws,
                w.codeowners_locks_judges,
                w.codeowners_locks_prod_and_foundation,
            )
        ),
        # Unapproved main facts.yaml reads or split pointers let main merges mutate production.
        w.main_merge_mutates_prod
        == z3.Or(z3.Not(w.single_iac_pointer), w.unapproved_main_facts_read),
        # Connect server stays coupled to runtime 1Password API exposure accounting.
        z3.Implies(w.connect_server_deployed, w.runtime_op_qps >= 0),
    ]


@dataclass
class GateAResult:
    consistent: bool
    unsat_core: list[str] = field(default_factory=list)
    proposal_checks: dict[str, dict[str, Any]] = field(default_factory=dict)
    redundancy: dict[str, dict[str, Any]] = field(default_factory=dict)
    advisory_notices: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)


@dataclass
class GateBResult:
    hard_errors: list[str] = field(default_factory=list)
    pending_findings: list[str] = field(default_factory=list)
    passed_checks: list[str] = field(default_factory=list)


@dataclass(frozen=True)
class RepoCheckContext:
    facts: dict[str, Any]
    laws_by_id: dict[str, dict[str, Any]]
    ratcheted: set[str]
    codeowners_paths: set[str]
    production_path: Path
    root: Path


PredicateFn = Callable[[SymbolicWorld], z3.BoolRef]
GateBCheckFn = Callable[[RepoCheckContext], list[GateBFinding]]
