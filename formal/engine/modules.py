"""Strict Pydantic validator, stratum poset builder, and path-ownership resolver."""

from __future__ import annotations

from pathlib import Path
from typing import Annotated, Any, Literal

import networkx as nx
import yaml
from pydantic import AfterValidator, BaseModel, ConfigDict, Field, ValidationError, model_validator

from formal.engine.paths import MODULES_PATH

__all__ = [
    "REQUIRED_FACETS",
    "REQUIRED_MODULES",
    "compute_stratum_poset",
    "load_modules",
    "resolve_path_owner",
    "validate_module_law_orthogonality",
    "validate_modules_doc",
    "validate_modules_file",
]

REQUIRED_MODULES = frozenset(f"MOD-0{i}" for i in range(1, 9))
REQUIRED_FACETS = frozenset({"network", "storage", "compute", "secrets", "telemetry", "ci"})


def _non_empty(val: str) -> str:
    if not val.strip():
        raise ValueError("must be non-empty text")
    return val


NonEmptyStr = Annotated[str, AfterValidator(_non_empty)]
ModId = Annotated[str, Field(pattern=r"^MOD-0[1-8]$")]
UnitId = Annotated[str, Field(pattern=r"^MOD-0[1-8](\.[a-z][a-z0-9_]*)?$")]
PlaneKind = Literal["cloud", "rescue", "home", "external_vps"]


class _StratumDef(BaseModel):
    model_config = ConfigDict(extra="forbid")
    below: list[NonEmptyStr] = Field(default_factory=list)
    plane: PlaneKind
    description: NonEmptyStr


class _CiSecretContract(BaseModel):
    model_config = ConfigDict(extra="forbid")
    bootstrap_allowlist: list[NonEmptyStr] = Field(min_length=1)
    write_capable_secrets: list[NonEmptyStr] = Field(min_length=1)
    account_rescue_blast_secrets: list[NonEmptyStr] = Field(default_factory=list)
    non_allowlist_ratchet_ceiling: Annotated[int, Field(strict=True, ge=0)]

    @model_validator(mode="after")
    def _check_subsets(self) -> _CiSecretContract:
        if len(self.bootstrap_allowlist) != len(set(self.bootstrap_allowlist)):
            raise ValueError("duplicate entry in ci_secret_contract.bootstrap_allowlist")
        if len(self.write_capable_secrets) != len(set(self.write_capable_secrets)):
            raise ValueError("duplicate entry in ci_secret_contract.write_capable_secrets")
        allow = set(self.bootstrap_allowlist)
        bad_w = sorted(set(self.write_capable_secrets) - allow)
        if bad_w:
            raise ValueError(f"write_capable_secrets not in bootstrap_allowlist: {bad_w}")
        bad_r = sorted(set(self.account_rescue_blast_secrets) - set(self.write_capable_secrets))
        if bad_r:
            raise ValueError(
                f"account_rescue_blast_secrets not in write_capable_secrets: {bad_r}"
            )
        return self


class _UnitFacets(BaseModel):
    model_config = ConfigDict(extra="forbid")
    network: NonEmptyStr
    storage: NonEmptyStr
    compute: NonEmptyStr
    secrets: NonEmptyStr
    telemetry: NonEmptyStr
    ci: NonEmptyStr


class _UnitDef(BaseModel):
    model_config = ConfigDict(extra="forbid")
    id: UnitId
    module: ModId
    stratum: NonEmptyStr
    title: NonEmptyStr
    owned_paths: list[NonEmptyStr] = Field(min_length=1)
    provides: list[NonEmptyStr] = Field(min_length=1)
    consumes: list[NonEmptyStr] = Field(default_factory=list)
    facets: _UnitFacets

    @model_validator(mode="after")
    def _check_prefix_match(self) -> _UnitDef:
        if not self.id.startswith(self.module):
            raise ValueError(f"unit id {self.id!r} must share prefix with module {self.module!r}")
        for field_name in ("provides", "consumes"):
            vals = getattr(self, field_name)
            if len(vals) != len(set(vals)):
                raise ValueError(f"unit {self.id!r}: duplicate entry in {field_name}")
        for p in self.owned_paths:
            if p.startswith("/") or ".." in p.split("/"):
                raise ValueError(f"unit {self.id!r}: owned_path {p!r} must be clean repo-relative")
        return self


class _ModulesDoc(BaseModel):
    model_config = ConfigDict(extra="forbid")
    schema_version: Literal[1]
    strata: dict[NonEmptyStr, _StratumDef] = Field(min_length=1)
    ci_secret_contract: _CiSecretContract
    units: list[_UnitDef] = Field(min_length=1)

    @model_validator(mode="after")
    def _check_graph_and_coverage(self) -> _ModulesDoc:
        strata_ids = set(self.strata)
        g = nx.DiGraph()
        g.add_nodes_from(strata_ids)
        for sid, sdef in self.strata.items():
            for dep in sdef.below:
                if dep not in strata_ids:
                    raise ValueError(f"stratum {sid!r}: unknown below ref {dep!r}")
                g.add_edge(dep, sid)
        if not nx.is_directed_acyclic_graph(g):
            cyc = nx.find_cycle(g, orientation="original")
            raise ValueError(f"stratum poset cycle: {cyc}")

        seen_units: set[str] = set()
        seen_mods: set[str] = set()
        seen_paths: dict[str, str] = {}
        provider_of: dict[str, str] = {}
        by_stratum: dict[str, list[str]] = {}
        for u in self.units:
            if u.id in seen_units:
                raise ValueError(f"duplicate unit id {u.id!r}")
            seen_units.add(u.id)
            seen_mods.add(u.module)
            if u.stratum not in strata_ids:
                raise ValueError(f"unit {u.id!r}: unknown stratum {u.stratum!r}")
            by_stratum.setdefault(u.stratum, []).append(u.id)
            for p in u.owned_paths:
                if p in seen_paths:
                    raise ValueError(
                        f"duplicate owned_path {p!r} in {seen_paths[p]!r} and {u.id!r}"
                    )
                seen_paths[p] = u.id
            for cap in u.provides:
                if cap in provider_of:
                    raise ValueError(
                        f"duplicate provides capability {cap!r} "
                        f"in {provider_of[cap]!r} and {u.id!r}"
                    )
                provider_of[cap] = u.id
        for u in self.units:
            below_or_eq_strata = {u.stratum} | nx.ancestors(g, u.stratum)
            allowed_units = {
                peer for b_st in below_or_eq_strata for peer in by_stratum.get(b_st, ())
            }
            for cap in u.consumes:
                prov = provider_of.get(cap)
                if prov is None:
                    raise ValueError(f"unit {u.id!r}: unknown consumes capability {cap!r}")
                if prov == u.id:
                    raise ValueError(f"unit {u.id!r}: cannot consume own capability {cap!r}")
                if prov not in allowed_units:
                    raise ValueError(
                        f"unit {u.id!r} ({u.stratum}): "
                        f"consumes {cap!r} from non-lower unit {prov!r}"
                    )
        missing_mods = sorted(REQUIRED_MODULES - seen_mods)
        if missing_mods:
            raise ValueError(f"modules.yaml missing coverage for modules: {missing_mods}")
        return self


def load_modules(path: Path = MODULES_PATH) -> dict[str, Any]:
    """Load raw YAML dict from formal/pinned/modules.yaml."""
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError(f"{path} must parse to a YAML mapping")
    return data


def validate_modules_doc(doc: dict[str, Any]) -> list[str]:
    """Validate an in-memory modules.yaml dict and return formatted error strings."""
    try:
        _ModulesDoc.model_validate(doc)
    except ValidationError as exc:
        return [
            f"modules.yaml: {'.'.join(str(x) for x in e['loc']) or 'root'}: {e['msg']}"
            for e in exc.errors()
        ]
    return []


def validate_modules_file(path: Path = MODULES_PATH) -> list[str]:
    """Validate formal/pinned/modules.yaml from disk."""
    try:
        doc = load_modules(path)
    except (OSError, yaml.YAMLError, ValueError) as exc:
        return [f"{path.name}: {exc}"]
    return validate_modules_doc(doc)


def compute_stratum_poset(modules_doc: dict[str, Any]) -> dict[str, set[str]]:
    """Return {unit_id: {other_unit_id | stratum(other) <= stratum(unit_id)}}."""
    strata = modules_doc.get("strata") or {}
    g = nx.DiGraph()
    g.add_nodes_from(strata.keys())
    for sid, sdef in strata.items():
        for below_id in sdef.get("below") or ():
            if below_id in strata:
                g.add_edge(below_id, sid)
    if not nx.is_directed_acyclic_graph(g):
        raise ValueError("stratum poset must be acyclic")
    units = modules_doc.get("units") or []
    by_stratum: dict[str, list[str]] = {}
    for u in units:
        by_stratum.setdefault(str(u["stratum"]), []).append(str(u["id"]))
    out: dict[str, set[str]] = {}
    for u in units:
        uid = str(u["id"])
        st = str(u["stratum"])
        below_or_eq_strata = {st} | nx.ancestors(g, st)
        out[uid] = {
            peer for b_st in below_or_eq_strata for peer in by_stratum.get(b_st, ())
        }
    return out


def resolve_path_owner(rel_posix: str, modules_doc: dict[str, Any]) -> tuple[str | None, list[str]]:
    """Resolve the single owning unit via longest-prefix matching (trailing '/' = dir prefix)."""
    matches: list[tuple[int, str, str]] = []
    for u in modules_doc.get("units") or ():
        uid = str(u["id"])
        for pat in u.get("owned_paths") or ():
            if pat.endswith("/"):
                if rel_posix.startswith(pat):
                    matches.append((len(pat), uid, pat))
            elif rel_posix == pat:
                matches.append((len(pat) + 10000, uid, pat))
    if not matches:
        return None, []
    best_len = max(m[0] for m in matches)
    winners = sorted({m[1] for m in matches if m[0] == best_len})
    if len(winners) > 1:
        return None, winners
    return winners[0], winners


def validate_module_law_orthogonality(
    laws: list[dict[str, Any]],
    spec_law_ids: set[str],
) -> list[str]:
    """Enforce R <-> MOD forward coverage and reverse pruning from single-source enforced_by."""
    errors: list[str] = []
    confirmed_mods: set[str] = set()
    for law in laws:
        lid = str(law.get("id") or "")
        status = law.get("status")
        mods = list(law.get("enforced_by") or ())
        unknown = sorted(set(mods) - REQUIRED_MODULES)
        if unknown:
            errors.append(f"{lid}: enforced_by references unknown modules {unknown}")
        if status in {"Confirmed", "Deprecated-Pending"} and not mods:
            errors.append(f"{lid}: active law must declare enforced_by")
        if status == "Confirmed":
            if lid not in spec_law_ids:
                errors.append(f"{lid}: confirmed law has zero Z3 clauses in SPECS")
            confirmed_mods.update(mods)
    pruned_gaps = sorted(REQUIRED_MODULES - confirmed_mods)
    for mod in pruned_gaps:
        errors.append(
            f"module {mod}: reverse-pruning violation (enforced by zero Confirmed laws)"
        )
    return errors
