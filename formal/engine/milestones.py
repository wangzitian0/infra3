"""Strict Pydantic validator, ExecAfter DAG builder, and R x MOD x V orthogonality checks."""

from __future__ import annotations

from pathlib import Path
from typing import Annotated, Any, Literal

import networkx as nx
import yaml
from pydantic import AfterValidator, BaseModel, ConfigDict, Field, ValidationError, model_validator

from formal.engine.modules import REQUIRED_MODULES
from formal.engine.paths import MILESTONES_PATH

__all__ = [
    "REQUIRED_PHASES",
    "REQUIRED_V22_GATES",
    "compute_gate_ancestors",
    "load_milestones",
    "validate_milestone_orthogonality",
    "validate_milestones_doc",
    "validate_milestones_file",
]

REQUIRED_PHASES = ("M1", "M2", "M3", "M4")
REQUIRED_V22_GATES = frozenset(
    {
        "V-M1-01",
        *(f"V-M2-{i:02d}" for i in range(1, 11)),
        *(f"V-M3-{i:02d}" for i in range(0, 8)),
        *(f"V-M4-{i:02d}" for i in range(1, 5)),
    }
)


def _non_empty(val: str) -> str:
    if not val.strip():
        raise ValueError("must be non-empty text")
    return val


NonEmptyStr = Annotated[str, AfterValidator(_non_empty)]
PhaseId = Literal["M1", "M2", "M3", "M4"]
GateId = Annotated[str, Field(pattern=r"^V-M\d+-\d+$")]
LawId = Annotated[str, Field(pattern=r"^R-\d{3}$")]
ModId = Annotated[str, Field(pattern=r"^MOD-0[1-8]$")]


class _PhaseDef(BaseModel):
    model_config = ConfigDict(extra="forbid")
    kind: Literal["active", "proposal"]
    title: NonEmptyStr
    goal: NonEmptyStr


class _GateDef(BaseModel):
    model_config = ConfigDict(extra="forbid")
    id: GateId
    phase: PhaseId
    title: NonEmptyStr
    exec_after: list[GateId] = Field(default_factory=list)
    delivers_modules: list[ModId] = Field(min_length=1)
    proposal_law: LawId | None = None

    @model_validator(mode="after")
    def _check_gate_fields(self) -> _GateDef:
        if not self.id.startswith(f"V-{self.phase}-"):
            raise ValueError(f"gate {self.id!r} must match phase prefix V-{self.phase}-")
        if self.phase == "M4" and self.proposal_law is None:
            raise ValueError(f"proposal gate {self.id!r} must declare proposal_law")
        if self.phase != "M4" and self.proposal_law is not None:
            raise ValueError(f"active gate {self.id!r} must not declare proposal_law")
        for field_name in ("exec_after", "delivers_modules"):
            vals = getattr(self, field_name)
            if len(vals) != len(set(vals)):
                raise ValueError(f"gate {self.id!r}: duplicate entry in {field_name}")
        return self


class _MilestonesDoc(BaseModel):
    model_config = ConfigDict(extra="forbid")
    schema_version: Literal[1]
    phases: dict[PhaseId, _PhaseDef]
    gates: list[_GateDef] = Field(min_length=1)

    @model_validator(mode="after")
    def _check_dag_and_barriers(self) -> _MilestonesDoc:
        missing_phases = [p for p in REQUIRED_PHASES if p not in self.phases]
        if missing_phases:
            raise ValueError(f"milestones.yaml missing phases: {missing_phases}")
        for pid, pdef in self.phases.items():
            want_kind = "proposal" if pid == "M4" else "active"
            if pdef.kind != want_kind:
                raise ValueError(f"phase {pid!r} must have kind={want_kind!r}")

        by_id: dict[str, _GateDef] = {}
        for g in self.gates:
            if g.id in by_id:
                raise ValueError(f"duplicate gate id {g.id!r}")
            by_id[g.id] = g
        missing_gates = sorted(REQUIRED_V22_GATES - set(by_id))
        if missing_gates:
            raise ValueError(f"milestones.yaml missing V2.2 gates: {missing_gates}")

        graph = nx.DiGraph()
        graph.add_nodes_from(by_id)
        for gid, gdef in by_id.items():
            for pre in gdef.exec_after:
                if pre not in by_id:
                    raise ValueError(f"gate {gid!r}: unknown exec_after ref {pre!r}")
                graph.add_edge(pre, gid)
        if not nx.is_directed_acyclic_graph(graph):
            cyc = nx.find_cycle(graph, orientation="original")
            raise ValueError(f"milestone exec_after cycle: {cyc}")

        m2_non_barrier = [g.id for g in self.gates if g.phase == "M2" and g.id != "V-M2-10"]
        for gid, gdef in by_id.items():
            anc = nx.ancestors(graph, gid)
            if gdef.phase == "M2" and "V-M1-01" not in anc:
                raise ValueError(f"M2 gate {gid!r} must depend transitively on V-M1-01")
            if gid == "V-M2-10":
                missing_m2 = sorted(set(m2_non_barrier) - anc)
                if missing_m2:
                    raise ValueError(
                        f"barrier gate V-M2-10 missing M2 prerequisites: {missing_m2}"
                    )
            if gdef.phase in {"M3", "M4"} and "V-M2-10" not in anc:
                raise ValueError(f"{gdef.phase} gate {gid!r} must depend transitively on V-M2-10")

        delivered_active = {
            m for g in self.gates if g.phase != "M4" for m in g.delivers_modules
        }
        missing_mods = sorted(REQUIRED_MODULES - delivered_active)
        if missing_mods:
            raise ValueError(
                f"active M1..M3 gates missing delivery for modules: {missing_mods}"
            )
        return self


def load_milestones(path: Path = MILESTONES_PATH) -> dict[str, Any]:
    """Load raw YAML dict from formal/intent/milestones.yaml."""
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError(f"{path} must parse to a YAML mapping")
    return data


def validate_milestones_doc(doc: dict[str, Any]) -> list[str]:
    """Validate an in-memory milestones.yaml dict and return formatted error strings."""
    try:
        _MilestonesDoc.model_validate(doc)
    except ValidationError as exc:
        return [
            f"milestones.yaml: {'.'.join(str(x) for x in e['loc']) or 'root'}: {e['msg']}"
            for e in exc.errors()
        ]
    return []


def validate_milestones_file(path: Path = MILESTONES_PATH) -> list[str]:
    """Validate formal/intent/milestones.yaml from disk."""
    try:
        doc = load_milestones(path)
    except (OSError, yaml.YAMLError, ValueError) as exc:
        return [f"{path.name}: {exc}"]
    return validate_milestones_doc(doc)


def compute_gate_ancestors(milestones_doc: dict[str, Any]) -> dict[str, set[str]]:
    """Return {gate_id: transitive prerequisite gate_ids} from exec_after."""
    gates = milestones_doc.get("gates") or []
    graph = nx.DiGraph()
    for g in gates:
        graph.add_node(str(g["id"]))
    for g in gates:
        gid = str(g["id"])
        for pre in g.get("exec_after") or ():
            if pre in graph:
                graph.add_edge(str(pre), gid)
    if not nx.is_directed_acyclic_graph(graph):
        raise ValueError("milestone exec_after graph must be acyclic")
    return {str(g["id"]): nx.ancestors(graph, str(g["id"])) for g in gates}


def validate_milestone_orthogonality(
    milestones_doc: dict[str, Any],
    laws: list[dict[str, Any]],
    spec_gates_by_law: dict[str, set[str]],
    ratchet: dict[str, Any] | None = None,
) -> list[str]:
    """Validate V <-> R orthogonality, ratchet_at placement, and ratchet prefix closure."""
    errors: list[str] = []
    gates = milestones_doc.get("gates") or []
    by_gate = {str(g["id"]): g for g in gates if g.get("id")}
    by_law = {str(law["id"]): law for law in laws if law.get("id")}
    try:
        ancestors = compute_gate_ancestors(milestones_doc)
    except ValueError as exc:
        errors.append(str(exc))
        ancestors = {}

    for gid, g in sorted(by_gate.items()):
        verified = {lid for lid, gs in spec_gates_by_law.items() if gid in gs}
        if not verified:
            errors.append(f"gate {gid}: has zero Z3 clauses in SPECS")
        prop_lid = g.get("proposal_law")
        if prop_lid is not None:
            if prop_lid not in by_law:
                errors.append(f"gate {gid}: unknown proposal_law {prop_lid!r}")
            elif prop_lid in spec_gates_by_law and prop_lid not in verified:
                errors.append(
                    f"gate {gid}: proposal_law {prop_lid!r} has zero Z3 clauses at {gid}"
                )

    for lid, gs in sorted(spec_gates_by_law.items()):
        undeclared = sorted(gs - set(by_gate))
        if undeclared:
            errors.append(f"{lid}: SPECS references undeclared milestone gates {undeclared}")

    for lid, law in sorted(by_law.items()):
        status = law.get("status")
        ra = law.get("ratchet_at")
        if status in {"Confirmed", "Deprecated-Pending"}:
            if not ra:
                errors.append(f"{lid}: active law must declare ratchet_at")
            elif ra not in by_gate:
                errors.append(f"{lid}: ratchet_at {ra!r} is not declared in milestones.yaml")
            elif lid in spec_gates_by_law:
                law_gates = spec_gates_by_law[lid]
                closes_all = bool(law_gates) and law_gates.issubset(
                    ancestors.get(ra, set()) | {ra}
                )
                if ra not in law_gates and not closes_all:
                    errors.append(
                        f"{lid}: ratchet_at {ra!r} neither verifies {lid} "
                        f"nor closes its clause gates {sorted(law_gates)}"
                    )
        elif ra is not None and ra not in by_gate:
            errors.append(f"{lid}: ratchet_at {ra!r} is not declared in milestones.yaml")
        elif status == "Proposal" and ra is not None and lid in spec_gates_by_law:
            law_gates = spec_gates_by_law[lid]
            closes_all = bool(law_gates) and law_gates.issubset(
                ancestors.get(ra, set()) | {ra}
            )
            if ra not in law_gates and not closes_all:
                errors.append(
                    f"{lid}: ratchet_at {ra!r} neither verifies {lid} "
                    f"nor closes its clause gates {sorted(law_gates)}"
                )

    if ratchet is not None:
        ratcheted = list(ratchet.get("ratcheted_gates") or ())
        ratcheted_set = set(ratcheted)
        for rg in ratcheted:
            if rg not in by_gate:
                errors.append(f"ratcheted_gates contains undeclared gate {rg!r}")
                continue
            missing_pre = sorted(ancestors.get(rg, set()) - ratcheted_set)
            if missing_pre:
                errors.append(
                    f"ratcheted_gates includes {rg!r} without prerequisites {missing_pre}"
                )
            prop_lid = by_gate[rg].get("proposal_law")
            if prop_lid is not None:
                prop_law = by_law.get(prop_lid)
                if prop_law is None or prop_law.get("status") != "Confirmed":
                    errors.append(
                        f"ratcheted_gates includes proposal gate {rg!r} "
                        f"before {prop_lid} is Confirmed"
                    )
    return errors
