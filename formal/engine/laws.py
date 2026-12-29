"""Pydantic law/ratchet schema validation, NetworkX DAG impact closure, and coupling checks."""

from __future__ import annotations

from pathlib import Path
from typing import Annotated, Any, Literal

import networkx as nx
import yaml
import z3
from pydantic import AfterValidator, BaseModel, ConfigDict, Field, ValidationError, model_validator

from formal.engine.milestones import (
    load_milestones,
    validate_milestone_orthogonality,
    validate_milestones_file,
)
from formal.engine.modules import (
    validate_module_law_orthogonality,
    validate_modules_file,
)
from formal.engine.paths import (
    CONFIRMED_PATH,
    MILESTONES_PATH,
    MODULES_PATH,
    PROPOSALS_PATH,
    RATCHET_PATH,
    is_strict_int,
)
from formal.engine.priors import known_prior_refs, load_priors, validate_priors
from formal.engine.registry import (
    PREDICATES,
    SPECS,
    PredicateFn,
    build_axioms,
    collect_symbol_names,
    ensure_formal_registered,
)
from formal.model.world import (
    GRAPH_EDGE_FIELDS,
    build_world,
    scalar_world_field_names,
)


def _non_empty(val: str) -> str:
    if not val.strip():
        raise ValueError("must be non-empty text")
    return val


PosInt = Annotated[int, Field(strict=True, gt=0)]
NonEmptyStr = Annotated[str, AfterValidator(_non_empty)]
HttpsUrl = Annotated[str, Field(pattern=r"^https://\S+$")]
LawId = Annotated[str, Field(pattern=r"^R-\d{3}$")]
ModId = Annotated[str, Field(pattern=r"^MOD-0[1-8]$")]
GateId = Annotated[str, Field(pattern=r"^V-M\d+-\d+$")]
LawStatus = Literal["Proposal", "Confirmed", "Deprecated-Pending", "Deprecated"]
LawPriority = Literal["P0", "P1", "P2"]

_LAW_PARAM_BOUNDS: dict[str, dict[str, tuple[str, int]]] = {
    "R-005": {"host_rollback_max_minutes": ("le", 10)},
    "R-008": {"rescue_browser_app_count": ("ge", 5)},
    "R-009": {"min_vps_offline_autonomy_days": ("ge", 7)},
    "R-015": {"sdk_contract_env_var_count": ("ge", 12)},
    "R-016": {
        "max_component_swap_touch_points": ("le", 2),
        "max_platform_swap_exceptions": ("le", 3),
        "max_external_rebuild_sources": ("le", 3),
    },
    "R-025": {"max_glue_to_compose_ratio": ("le", 3)},
}


class LawModel(BaseModel):
    model_config = ConfigDict(extra="forbid")
    id: LawId
    title: NonEmptyStr
    status: LawStatus
    priority: LawPriority
    superseded_by: LawId | None = None
    depends_on: list[LawId] = Field(default_factory=list)
    enforced_by: list[ModId] = Field(default_factory=list)
    ratchet_at: GateId | None = None
    predicate: NonEmptyStr | None = None
    prior_refs: list[NonEmptyStr] = Field(default_factory=list)
    params: dict[NonEmptyStr, PosInt] = Field(default_factory=dict)
    required_codeowners: list[NonEmptyStr] = Field(default_factory=list)
    sources: list[HttpsUrl] = Field(default_factory=list)
    clauses: list[NonEmptyStr] = Field(min_length=1)

    @model_validator(mode="after")
    def _check_status_fields(self) -> LawModel:
        if self.status in {"Deprecated", "Deprecated-Pending"} and not self.superseded_by:
            raise ValueError("deprecated law must declare valid superseded_by ref")
        if self.status in {"Confirmed", "Deprecated-Pending"} and not self.predicate:
            raise ValueError("active law must declare predicate")
        if self.status == "Deprecated" and self.predicate is not None:
            raise ValueError("Deprecated tombstone law must not declare an active Z3 predicate")
        for key, (op, limit) in _LAW_PARAM_BOUNDS.get(self.id, {}).items():
            if key not in self.params:
                raise ValueError(f"missing required params.{key}")
            val = self.params[key]
            if op == "ge" and val < limit:
                raise ValueError(f"params.{key} must be >= {limit} (got {val})")
            if op == "le" and val > limit:
                raise ValueError(f"params.{key} must be <= {limit} (got {val})")
        return self


class ConfirmedFileModel(BaseModel):
    model_config = ConfigDict(extra="forbid")
    schema_version: Literal[1]
    laws: list[LawModel]

    @model_validator(mode="after")
    def _no_proposals(self) -> ConfirmedFileModel:
        for law in self.laws:
            if law.status == "Proposal":
                raise ValueError(f"{law.id}: Proposal status is disallowed in confirmed.yaml")
            if law.status in {"Confirmed", "Deprecated-Pending"}:
                if not law.enforced_by:
                    raise ValueError(f"{law.id}: active law must declare enforced_by")
                if law.ratchet_at is None:
                    raise ValueError(f"{law.id}: active law must declare ratchet_at")
        return self


class ProposalsFileModel(BaseModel):
    model_config = ConfigDict(extra="forbid")
    schema_version: Literal[1]
    proposals: list[LawModel]

    @model_validator(mode="after")
    def _only_proposals(self) -> ProposalsFileModel:
        for prop in self.proposals:
            if prop.status != "Proposal":
                raise ValueError(f"{prop.id}: proposals.yaml only allows status 'Proposal'")
        return self


class RatchetModel(BaseModel):
    model_config = ConfigDict(extra="forbid")
    schema_version: Literal[1]
    ratcheted_gates: list[GateId] = Field(default_factory=list)
    max_assumed_facts: Annotated[int, Field(strict=True, ge=0)] = 0
    max_env_allow: Annotated[int, Field(strict=True, ge=0)] = 0
    allowed_pending_rows: list[Annotated[str, Field(pattern=r"^R-\d{3}:V-M\d-\d{2}$")]] = Field(
        default_factory=list
    )
    pinned_clauses: dict[LawId, dict[NonEmptyStr, NonEmptyStr]] = Field(default_factory=dict)
    undecided_clauses: list[Annotated[str, Field(pattern=r"^R-\d{3}:[a-z0-9_]+$")]] = Field(
        default_factory=list
    )


def law_param(laws: list[dict[str, Any]], law_id: str, key: str, default: int) -> int:
    """Read a subjective integer param owned by a law, falling back to default."""
    for law in laws:
        if law.get("id") == law_id:
            params = law.get("params")
            if isinstance(params, dict):
                val = params.get(key)
                if is_strict_int(val) and val > 0:
                    return val
    return default


def load_confirmed_laws(path: Path = CONFIRMED_PATH) -> list[dict[str, Any]]:
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict) or not isinstance(data.get("laws"), list):
        raise ValueError(f"{path} must contain a top-level 'laws' list")
    return data["laws"]


def load_proposals(path: Path = PROPOSALS_PATH) -> list[dict[str, Any]]:
    if not path.is_file():
        return []
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict) or not isinstance(data.get("proposals"), list):
        raise ValueError(f"{path} must contain a top-level 'proposals' list")
    return data["proposals"]


def load_laws(
    confirmed_path: Path = CONFIRMED_PATH,
    proposals_path: Path = PROPOSALS_PATH,
) -> list[dict[str, Any]]:
    return [*load_confirmed_laws(confirmed_path), *load_proposals(proposals_path)]


def load_ratchet(path: Path = RATCHET_PATH) -> dict[str, Any]:
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError(f"{path} must be a YAML mapping")
    out: dict[str, Any] = {
        "ratcheted_gates": list(data.get("ratcheted_gates") or ()),
        "undecided_clauses": list(data.get("undecided_clauses") or ()),
        "allowed_pending_rows": list(data.get("allowed_pending_rows") or ()),
        "pinned_clauses": dict(data.get("pinned_clauses") or {}),
    }
    for key in ("max_assumed_facts", "max_env_allow"):
        if key in data:
            val = data[key]
            if not is_strict_int(val) or val < 0:
                raise ValueError(f"{path}: {key} must be a non-negative integer")
            out[key] = val
    return out


def validate_law_files(
    confirmed_path: Path = CONFIRMED_PATH,
    proposals_path: Path = PROPOSALS_PATH,
    ratchet_path: Path = RATCHET_PATH,
    modules_path: Path = MODULES_PATH,
    milestones_path: Path = MILESTONES_PATH,
) -> list[str]:
    """Validate raw YAML law files strictly via Pydantic schemas."""
    errors: list[str] = []
    checks: list[tuple[Path, type[BaseModel]]] = [
        (confirmed_path, ConfirmedFileModel),
        (ratchet_path, RatchetModel),
    ]
    if proposals_path.is_file():
        checks.append((proposals_path, ProposalsFileModel))
    for path, model_cls in checks:
        try:
            raw = yaml.safe_load(path.read_text(encoding="utf-8"))
            model_cls.model_validate(raw)
        except (OSError, yaml.YAMLError, ValidationError) as exc:
            errors.append(f"{path.name}: {exc}")
    if modules_path.is_file() or modules_path == MODULES_PATH:
        errors.extend(validate_modules_file(modules_path))
    if milestones_path.is_file() or milestones_path == MILESTONES_PATH:
        errors.extend(validate_milestones_file(milestones_path))
    return errors


def validate_world_coupling(
    extra_predicates: dict[str, PredicateFn] | None = None,
    facts: dict[str, Any] | None = None,
    priors: dict[str, Any] | None = None,
    laws: list[dict[str, Any]] | None = None,
) -> list[str]:
    """Verify every scalar World symbol and graph relation is referenced in axioms or specs."""
    ensure_formal_registered()
    w = build_world(facts=facts)
    all_preds = dict(PREDICATES)
    if extra_predicates:
        all_preds.update(extra_predicates)
    exprs: list[z3.ExprRef] = list(build_axioms(w, facts=facts, priors=priors, laws=laws))
    for fn in all_preds.values():
        exprs.append(fn(w))
    referenced = collect_symbol_names(exprs)
    declared = set(scalar_world_field_names())
    orphans = sorted(declared - referenced)
    graph_orphans = sorted(
        rel
        for rel, fn in (
            *((r, getattr(w, r)) for r in GRAPH_EDGE_FIELDS),
            *w.env.rel.items(),
        )
        if fn.name() not in referenced
    )
    errs: list[str] = []
    if orphans:
        errs.append(f"unreferenced World symbols: {orphans}")
    if graph_orphans:
        errs.append(f"unreferenced graph relations: {graph_orphans}")
    return errs


def spec_gates_by_law(facts: dict[str, Any] | None = None) -> dict[str, set[str]]:
    """Return {law_id: {gate_id, ...}} derived strictly from single-source SPECS."""
    ensure_formal_registered()
    w = build_world("orth_", facts=facts)
    return {
        lid: {gate for gate, _tag, _expr in entry.clauses_fn(w)}
        for lid, entry in SPECS.items()
    }


def _build_dependency_graph(laws: list[dict[str, Any]]) -> nx.DiGraph:
    g = nx.DiGraph()
    ids = {str(law["id"]) for law in laws if law.get("id")}
    g.add_nodes_from(ids)
    for law in laws:
        lid = str(law.get("id", ""))
        for dep in law.get("depends_on") or ():
            if dep in ids and lid in ids:
                g.add_edge(dep, lid)
    return g


def validate_laws(
    laws: list[dict[str, Any]],
    extra_predicates: dict[str, PredicateFn] | None = None,
    facts: dict[str, Any] | None = None,
    priors: dict[str, Any] | None = None,
) -> list[str]:
    """Validate law schemas, refs, NetworkX DAG acyclicity, and World coupling."""
    ensure_formal_registered()
    ref_priors = priors if priors is not None else load_priors()
    valid_prior_refs = known_prior_refs(ref_priors)
    known_preds = set(PREDICATES) | set(extra_predicates or {})
    errors: list[str] = validate_priors(ref_priors)
    by_id: dict[str, dict[str, Any]] = {}
    for law in laws:
        lid = str(law.get("id", "")).strip()
        if not lid:
            errors.append("law entry missing id")
            continue
        if lid in by_id:
            errors.append(f"duplicate law id {lid!r}")
            continue
        by_id[lid] = law
        try:
            model = LawModel.model_validate(law)
        except ValidationError as exc:
            for e in exc.errors():
                loc = ".".join(str(x) for x in e["loc"])
                errors.append(f"{lid}: {loc}: {e['msg']} (got {e.get('input')!r})")
            continue
        if model.predicate is not None and model.predicate not in known_preds:
            errors.append(f"{lid}: unknown predicate {model.predicate!r}")
        if model.status in {"Confirmed", "Deprecated-Pending"}:
            if not model.enforced_by:
                errors.append(f"{lid}: active law must declare enforced_by")
            if model.ratchet_at is None:
                errors.append(f"{lid}: active law must declare ratchet_at")
        for pref in model.prior_refs:
            if pref not in valid_prior_refs:
                errors.append(f"{lid}: unknown prior_ref {pref!r}")

    for lid, law in by_id.items():
        if lid in SPECS and law.get("status") == "Deprecated":
            errors.append(
                f"{lid}: Deprecated law must not register an active Z3 spec "
                + f"(move to {law.get('superseded_by')})"
            )
        for dep in law.get("depends_on") or ():
            if dep not in by_id:
                errors.append(f"{lid}: dangling depends_on reference {dep!r}")
        sup = law.get("superseded_by")
        if sup is not None and sup not in by_id:
            errors.append(f"{lid}: invalid superseded_by reference {sup!r}")

    graph = _build_dependency_graph(list(by_id.values()))
    if not nx.is_directed_acyclic_graph(graph):
        for u, v, *_ in nx.find_cycle(graph, orientation="original"):
            errors.append(f"dependency cycle involving {u} -> {v}")

    if MODULES_PATH.is_file():
        mod_errs = validate_modules_file(MODULES_PATH)
        errors.extend(mod_errs)
        if not mod_errs:
            errors.extend(
                validate_module_law_orthogonality(list(by_id.values()), set(SPECS))
            )
    if MILESTONES_PATH.is_file():
        ms_errs = validate_milestones_file(MILESTONES_PATH)
        errors.extend(ms_errs)
        if not ms_errs:
            errors.extend(
                validate_milestone_orthogonality(
                    load_milestones(MILESTONES_PATH),
                    list(by_id.values()),
                    spec_gates_by_law(facts),
                    ratchet=load_ratchet() if RATCHET_PATH.is_file() else None,
                )
            )

    errors.extend(
        validate_world_coupling(
            extra_predicates=extra_predicates,
            facts=facts,
            priors=ref_priors,
            laws=laws,
        )
    )
    return errors


def compute_impact(
    laws: list[dict[str, Any]],
    target_id: str,
    milestones_doc: dict[str, Any] | None = None,
) -> tuple[list[str], list[str], list[str]]:
    """Compute 3-hop impact closure (R_delta, MOD_delta, V_delta) via NetworkX DiGraph."""
    by_id = {law["id"]: law for law in laws}
    if target_id not in by_id:
        raise KeyError(f"unknown law id {target_id!r}")
    graph = _build_dependency_graph(laws)
    r_delta = sorted({target_id} | nx.descendants(graph, target_id))
    r_set = set(r_delta)
    mods = sorted({m for lid in r_delta for m in (by_id[lid].get("enforced_by") or ())})
    m_set = set(mods)
    v_gates_from_specs = spec_gates_by_law()
    gate_ids = {
        str(by_id[lid]["ratchet_at"]) for lid in r_delta if by_id[lid].get("ratchet_at")
    } | {g for lid in r_delta for g in v_gates_from_specs.get(lid, ())}
    ref_ms = (
        milestones_doc
        if milestones_doc is not None
        else (load_milestones(MILESTONES_PATH) if MILESTONES_PATH.is_file() else None)
    )
    if ref_ms is not None:
        for g in ref_ms.get("gates") or ():
            gid = str(g["id"])
            d_mods = set(g.get("delivers_modules") or ())
            prop_lid = g.get("proposal_law")
            if prop_lid is not None:
                prop_confirmed = (by_id.get(prop_lid) or {}).get("status") == "Confirmed"
                if prop_lid in r_set or (prop_confirmed and bool(d_mods & m_set)):
                    gate_ids.add(gid)
            elif bool(d_mods & m_set):
                gate_ids.add(gid)
    return r_delta, mods, sorted(gate_ids)
