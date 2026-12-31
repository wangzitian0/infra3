"""The module design (formal/pinned/modules.yaml): who owns a path, and which unit is below."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import networkx as nx

from lib.ssot import load_yaml_text

ROOT = Path(__file__).resolve().parents[2]


def load_modules(path: Path = ROOT / "formal/pinned/modules.yaml") -> dict[str, Any]:
    data = load_yaml_text(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError(f"{path} must parse to a YAML mapping")
    return data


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
