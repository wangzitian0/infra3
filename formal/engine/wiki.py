"""Deterministic Wiki renderer with L0->L1 derivations and dual counterexample certificates."""

from __future__ import annotations

from collections import Counter
from collections.abc import Iterable
from collections.abc import Set as AbstractSet
from typing import Any

from formal.engine.assumptions import (
    due_on,
    last_confirmed,
    load_assumptions,
    load_confirmations,
)
from formal.engine.derivation import derive_l1_thresholds, effective_outage_c_hr
from formal.engine.laws import compute_impact, spec_gates_by_law
from formal.engine.ledger import WORDS, Obligation
from formal.engine.live import load_live_facts
from formal.engine.milestones import compute_gate_ancestors, load_milestones
from formal.engine.modules import load_modules
from formal.engine.paths import LIVE_FACTS_REL, REPO_ROOT, load_facts
from formal.engine.priors import load_priors
from formal.engine.prove import ProofResult, prove_laws
from formal.engine.registry import PREDICATES, SPECS
from formal.engine.requirements import active_sentences, load_links, load_stories
from formal.engine.verify import VerifyResult, verify_repo


def _fmt_witness(witness: dict[str, str], *, max_items: int = 4) -> str:
    if not witness:
        return "-"
    items = sorted(witness.items())
    shown = [f"`{k}={v}`" for k, v in items[:max_items]]
    extra = f" (+{len(items) - max_items} more)" if len(items) > max_items else ""
    return ", ".join(shown) + extra


_OPEN = ("broken", "open")


def _judge(
    laws: list[dict[str, Any]],
    ratchet: dict[str, Any],
    priors: dict[str, Any],
    facts: dict[str, Any],
) -> tuple[VerifyResult, str]:
    """Verify the tree as of the newest live reading, so the page does not change with time."""
    readings = load_live_facts(REPO_ROOT / LIVE_FACTS_REL)
    as_of = max((r.observed_on for r in readings.values()), default=None)
    vr = verify_repo(facts, laws, ratchet, priors=priors, as_of=as_of)
    return vr, str(as_of or "today")


def _reads(
    obligations: list[Obligation],
    *,
    approved: bool = False,
    ancestor_reads: Iterable[str] = (),
    live_facts: AbstractSet[str] = frozenset(),
) -> str:
    """What a milestone step may claim from clauses, prerequisites, approval, and live readings."""
    states = {o.state for o in obligations}
    if "violated" in states:
        return "broken"
    if not obligations or states & {"not_built", "cannot_tell"}:
        return "open"
    anc = set(ancestor_reads)
    if anc & {"broken", "open", "waiting"}:
        return "waiting"
    has_live = any(
        o.state == "proved" and bool(set(o.rests_on) & live_facts) for o in obligations
    )
    if "assumed" in states or not approved or not has_live or any(r != "delivered" for r in anc):
        return "assumed"
    return "delivered"


def _step_reads(vr: VerifyResult, milestones: dict[str, Any]) -> dict[str, str]:
    """Compute one status label per milestone step across the whole verification board."""
    by_gate: dict[str, list[Obligation]] = {}
    step_states: dict[str, str] = {}
    for o in vr.obligations:
        if o.kind == "clause":
            by_gate.setdefault(o.gate, []).append(o)
        elif o.kind == "step":
            step_states[o.gate] = o.state
    approved_steps = {
        e.step
        for e in (vr.acceptance.steps if vr.acceptance else ())
        if e.approved_on is not None
    }
    ancestors = compute_gate_ancestors(milestones)
    live = frozenset(vr.live_facts)
    cache: dict[str, str] = {}

    def _eval(gid: str) -> str:
        if gid in cache:
            return cache[gid]
        st = step_states.get(gid)
        if st == "violated":
            cache[gid] = "broken"
            return cache[gid]
        if st in {"not_built", "cannot_tell"}:
            cache[gid] = "open"
            return cache[gid]
        cache[gid] = _reads(
            by_gate.get(gid, []),
            approved=gid in approved_steps,
            ancestor_reads=[_eval(a) for a in sorted(ancestors.get(gid, ()))],
            live_facts=live,
        )
        return cache[gid]

    all_ids = {
        str(g["id"]) for g in (milestones.get("gates") or ()) if not g.get("proposal_law")
    } | set(by_gate)
    return {gid: _eval(gid) for gid in sorted(all_ids)}


def _cell(obligation: Obligation) -> str:
    if obligation.state == "assumed":
        return ", ".join(f"`{r}`" for r in obligation.rests_on)
    return obligation.detail.replace("|", "\\|")[:160]


def _requirement_board(vr: VerifyResult, laws: list[dict[str, Any]]) -> list[str]:
    """What the owner judges: stories, sentences the formulas miss, formulas without a sentence."""
    links, stories = load_links(), load_stories()
    texts = active_sentences(laws)
    states = {o.id.removeprefix("story:"): o.state for o in vr.obligations if o.kind == "story"}
    waiting = [s for s in stories.stories if states.get(s.id) != "proved"]
    judged = {(s.law, s.sentence) for s in stories.stories if states.get(s.id) == "proved"}
    rows = [
        (law_id, link)
        for law_id in texts
        for link in links.links.get(law_id) or ()
        if link.sentence in texts[law_id]
    ]
    bare = sum(1 for _law, link in rows if not link.clauses)
    partly = sum(1 for _law, link in rows if link.clauses and link.missing)
    confirmed = sum(1 for law, link in rows if not link.missing and (law, link.sentence) in judged)
    lines = [
        "## Requirements",
        "",
        f"Sentences: {len(rows)}. Confirmed by a judged story: {confirmed}. Formulas miss a part: "
        + f"{partly}. Without a formula: {bare}. Linked by an agent only: "
        + f"{len(rows) - confirmed - partly - bare}.",
        f"Stories: {len(stories.stories) - len(waiting)} judged, {len(waiting)} waiting.",
        "",
        "### Stories waiting for the owner",
        "",
        "Say for each one whether the situation is allowed. The verdict shown is what the formulas",
        "say today.",
        "",
        "| Story | Requirement | Situation | Formulas say |",
        "| --- | --- | --- | --- |",
    ]
    for s in waiting:
        says = "does not agree" if states.get(s.id) == "violated" else s.verdict
        lines.append(f"| `{s.id}` | `{s.law}` | {s.story} | {says} |")
    lines += [
        "",
        "### Sentences and formulas that differ",
        "",
        "What the formulas of a sentence leave out, or ask beyond it.",
        "",
        "| Requirement | Sentence | Left out | Note |",
        "| --- | --- | --- | --- |",
    ]
    for law_id, link in rows:
        if link.missing or link.note:
            start = texts[law_id][link.sentence][:70].replace("|", "\\|")
            left = link.missing or ("the whole sentence" if not link.clauses else "")
            lines.append(f"| `{law_id}` | {start}… | {left} | {link.note} |")
    lines += [
        "",
        "### Formulas that no sentence states",
        "",
        "Each one needs a sentence, or has to go.",
        "",
        "| Formula | Note |",
        "| --- | --- |",
    ]
    lines += [f"| `{u.clause}` | {u.note} |" for u in links.unstated]
    return [*lines, ""]


def _assumption_board(vr: VerifyResult) -> list[str]:
    """What is assumed, how each assumption ends, and when it has to be confirmed again."""
    registry, seen = load_assumptions(), load_confirmations()
    state = {
        o.id.removeprefix("assumption:"): o.state for o in vr.obligations if o.kind == "assumption"
    }
    # An overdue assumption reads cannot_tell. It stays on the board until someone acts.
    open_rows = sorted(
        (due_on(entry, seen.get(sym)), sym, entry)
        for sym, entry in registry.items()
        if state.get(sym) != "proved"
    )
    done = sorted(sym for sym in registry if state.get(sym) == "proved")
    confirmed = {sym: last_confirmed(entry, seen.get(sym)) for _due, sym, entry in open_rows}
    never = sum(1 for day in confirmed.values() if not day)
    overdue = sum(1 for sym in confirmed if state.get(sym) == "cannot_tell")
    lines = [
        "## Assumptions",
        "",
        f"Open: {len(open_rows)}. Overdue: {overdue}. Never confirmed: {never}. "
        + f"No longer assumed: {len(done)}.",
        'After the due date the assumption reads "cannot tell", and a promotion fails if a P0',
        "requirement rests on it.",
        "",
        "| Assumed fact | Ends by | How | Issue | Last confirmed | Due |",
        "| --- | --- | --- | --- | --- | --- |",
    ]
    for due, sym, entry in open_rows:
        last = confirmed[sym].isoformat() if confirmed[sym] else "never"
        when = f"{due} (overdue)" if state.get(sym) == "cannot_tell" else str(due)
        lines.append(
            f"| `{sym}` | {entry.discharge} | {entry.how} | #{entry.issue} | {last} | {when} |"
        )
    return [*lines, ""]


def _design_board(vr: VerifyResult) -> list[str]:
    """Whether the requirements follow from the module design alone, formula by formula."""
    report = vr.design
    if report is None:
        return []
    follows = sum(v.state == "proved" for v in report.verdicts)
    state = {o.id.removeprefix("design:"): o.state for o in vr.obligations if o.kind == "design"}
    lines = [
        "## Module design",
        "",
        "`formal/model/design.yaml` states what each module decides. A formula follows when the",
        "axioms and those values alone prove it, so a change of design is judged before its code",
        "exists: `python3 -m formal.engine design --design <file>`.",
        "",
        f"Formulas of the covered steps: {follows} follow from the design, "
        + f"{len(report.verdicts) - follows} do not. "
        + f"Only the code can show {len(report.measured)}.",
        "",
    ]
    if report.errors or report.code_gaps:
        lines += ["### Open conflicts", ""]
        lines += [f"- {text}" for text in [*report.errors, *report.code_gaps]]
        lines.append("")
    lines += [
        "| Step | Formula | From the design | With the code | Rests on |",
        "| --- | --- | --- | --- | --- |",
    ]
    for v in sorted(report.verdicts, key=lambda v: (v.gate, v.ref)):
        rests = ", ".join(f"`{name}`" for name in v.uses) or "-"
        said = "follows" if v.state == "proved" else WORDS[v.state]
        lines.append(f"| `{v.gate}` | `{v.ref}` | {said} | {WORDS[state[v.ref]]} | {rests} |")
    lines += [f"| - | `{ref}` | {why} | - | - |" for ref, why in sorted(report.measured.items())]
    return [*lines, ""]


def _acceptance_board(vr: VerifyResult, laws: list[dict[str, Any]]) -> list[str]:
    """What each milestone step has to show, in the words of the requirements."""
    if vr.design is None or vr.acceptance is None:
        return []
    texts = active_sentences(laws)
    state = {o.gate: o.state for o in vr.obligations if o.kind == "step"}
    entries = {entry.step: entry for entry in vr.acceptance.steps}
    lines = [
        "## Milestone acceptance",
        "",
        "The owner approves what a step has to show by dating its list in",
        "`formal/intent/acceptance.yaml`. An unapproved step reads assumed at best.",
        "",
        "| Step | Approved | It has to show | State |",
        "| --- | --- | --- | --- |",
    ]
    for step in sorted(vr.design.covers):
        entry = entries.get(step)
        if entry is None:
            none = "no requirement sentence says what this step shows"
            lines.append(f"| `{step}` | - | {none} | - |")
            continue
        shows = "<br>".join(
            f"`{law}` " + texts.get(law, {}).get(digest, digest)[:100].replace("|", "\\|")
            for law, digest in (ref.split("/") for ref in entry.shows)
        )
        approved = entry.approved_on.isoformat() if entry.approved_on else "not yet"
        lines.append(f"| `{step}` | {approved} | {shows} | {WORDS[state[step]]} |")
    return [*lines, ""]


def _status_board(
    vr: VerifyResult, as_of: str, milestones: dict[str, Any], reads: dict[str, str]
) -> list[str]:
    """Render one state for each clause, grouped by milestone step."""
    clauses = [o for o in vr.obligations if o.kind == "clause"]
    count = Counter(o.state for o in clauses)
    by_gate: dict[str, list[Obligation]] = {}
    for o in clauses:
        by_gate.setdefault(o.gate, []).append(o)
    ancestors = compute_gate_ancestors(milestones)
    lines = [
        "## Status Board",
        "",
        "One state for each clause. `python3 -m formal.engine ledger` prints the same as JSON.",
        "",
        " · ".join(f"{word}: {count[state]}" for state, word in WORDS.items()),
        "",
        "### By milestone step",
        "",
        "| Step | Title | " + " | ".join(WORDS.values()) + " | Reads | Waits for |",
        "| --- | --- | " + " | ".join("---" for _ in WORDS) + " | --- | --- |",
    ]
    for gate in milestones.get("gates") or ():
        gid = str(gate["id"])
        states = Counter(o.state for o in by_gate.get(gid, []))
        cells = " | ".join(str(states[state]) for state in WORDS)
        waits = sorted(p for p in ancestors.get(gid, ()) if reads.get(p) in _OPEN)
        shown = ", ".join(f"`{p}`" for p in waits) or "-"
        lines.append(
            f"| `{gid}` | {gate['title']} | {cells} | {reads.get(gid, '-')} | {shown} |"
        )
    order = [str(g["id"]) for g in milestones.get("gates") or ()]
    unproved = sorted(
        (o for o in clauses if o.state != "proved"),
        key=lambda o: (order.index(o.gate) if o.gate in order else len(order), o.id),
    )
    lines += [
        "",
        "### Not proved",
        "",
        "| Step | Obligation | State | Rests on, or why |",
        "| --- | --- | --- | --- |",
    ]
    lines += [f"| `{o.gate}` | `{o.id}` | {WORDS[o.state]} | {_cell(o)} |" for o in unproved]
    lines += [
        "",
        f"Assumed literals: {len(vr.assumed_facts)}, of which {len(vr.live_facts)} have a live "
        + f"reading. Judged as of {as_of}; `python3 -m formal.engine check` uses today's date.",
        "",
        "| Live reading | Observed on |",
        "| --- | --- |",
    ]
    lines += [f"| `{sym}` | {day} |" for sym, day in vr.live_facts.items()]
    return [*lines, ""]


def render_wiki(
    confirmed_laws: list[dict[str, Any]],
    proposals: list[dict[str, Any]],
    ratchet: dict[str, Any],
    priors: dict[str, Any] | None = None,
    facts: dict[str, Any] | None = None,
    *,
    proof: ProofResult | None = None,
) -> str:
    ref_priors = priors if priors is not None else load_priors()
    ref_facts = facts if facts is not None else load_facts()
    all_laws = [*confirmed_laws, *proposals]
    vr, as_of = _judge(all_laws, ratchet, ref_priors, ref_facts)
    ms_doc = load_milestones()
    gate_reads = _step_reads(vr, ms_doc)
    proof = proof if proof is not None else prove_laws(all_laws, facts=ref_facts, priors=ref_priors)
    d = derive_l1_thresholds(ref_priors)

    lines = [
        "<!-- DO NOT EDIT: generated by python3 -m formal.engine render-wiki -->",
        "",
        "# Formal Requirements Matrix (`R-*` × `MOD-*` × `V-*`)",
        "",
        "This page is deterministically generated from `formal/intent/confirmed.yaml`, "
        + "`formal/model/proposals.yaml`, `formal/pinned/priors.yaml`, "
        + "and `formal/pinned/ratchet.yaml`. "
        + "The status board also judges the files of this repository.",
        "",
        *_requirement_board(vr, all_laws),
        *_design_board(vr),
        *_acceptance_board(vr, all_laws),
        *_assumption_board(vr),
        *_status_board(vr, as_of, ms_doc, gate_reads),
        "## Confirmed & Deprecated Laws (`formal/intent/confirmed.yaml`)",
        "",
    ]
    for law in confirmed_laws:
        lid = str(law["id"])
        deps = ", ".join(law.get("depends_on") or ()) or "-"
        mods = ", ".join(law.get("enforced_by") or ()) or "-"
        gate = str(law.get("ratchet_at") or "-")
        active = gate_reads.get(gate, "no clause")
        lines.append(
            f"### `{lid}` {law['title']} "
            + f"(`{law['status']}`, {law['priority']}, `{gate}`: {active})"
        )
        lines.append("")
        lines.append(f"Depends on: {deps} · Enforced by: {mods}")
        if law.get("status") == "Deprecated":
            lines.append(f"Tombstone: superseded by `{law.get('superseded_by', '-')}`")
        else:
            pred = str(law.get("predicate") or "-")
            pred_tag = f"`{pred}`" if pred in PREDICATES else "-"
            spec_tag = "unified Z3 spec" if lid in SPECS else "none"
            lines.append(f"Verification: predicate {pred_tag} · Repo check: {spec_tag}")
            om = (proof.redundancy.get(lid) or {}).get("omission_witness") or {}
            if om:
                lines.append(f"Omission witness (without `{lid}`): {_fmt_witness(om, max_items=5)}")
        if law.get("prior_refs"):
            lines.append(f"Priors: {', '.join(law['prior_refs'])}")
        if law.get("sources"):
            lines.append(f"Sources: {', '.join(law['sources'])}")
        lines.append("")
        for idx, clause in enumerate(law.get("clauses") or (), start=1):
            lines.append(f"{idx}. {clause}")
        lines.append("")

    lines.append("## Proposal Inbox (`formal/model/proposals.yaml`, non-blocking)")
    lines.append("")
    for prop in proposals:
        deps = ", ".join(prop.get("depends_on") or ()) or "-"
        mods = ", ".join(prop.get("enforced_by") or ()) or "-"
        gate = str(prop.get("ratchet_at") or "-")
        lines.append(f"### `{prop['id']}` {prop['title']} (`{prop['status']}`, {prop['priority']})")
        lines.append("")
        lines.append(f"Depends on: {deps} · Target modules: {mods} · Planned ratchet: `{gate}`")
        if prop.get("sources"):
            lines.append(f"Sources: {', '.join(prop['sources'])}")
        lines.append("")
        for idx, clause in enumerate(prop.get("clauses") or (), start=1):
            lines.append(f"{idx}. {clause}")
        lines.append("")

    sla = ref_priors["sla"]
    total_c_hr = d.baseline_expected_downtime_c_hr
    lines.append("## Empirical Priors & External Citations (`formal/pinned/priors.yaml`)")
    lines.append("")
    lines.append(
        f"Baseline expected downtime: `{total_c_hr / 100:.2f}` h/yr "
        + f"(2x drift: `{total_c_hr * 2 / 100:.2f}` h/yr, "
        + f"+20.00h fiber-cut shock: `{(total_c_hr + sla['black_swan_fiber_cut_c_hr']) / 100:.2f}` "
        + f"h/yr, budget: `{sla['annual_downtime_budget_c_hr'] / 100:.2f}` h/yr). "
        + f"1Password backoff 11th call: `t = {d.unseal_11th_call_elapsed_sec}s` "
        + "(`> 3600s`, `<= 10/hr`)."
    )
    lines.append("")
    lines.append("| Outage Prior | Expected (h/yr) | Source / Basis |")
    lines.append("| --- | --- | --- |")
    for item in ref_priors["outage_priors"]:
        eff = effective_outage_c_hr(item) / 100.0
        cite = item.get("source_url") or item.get("basis", "")
        lines.append(f"| `{item['id']}` | {eff:.2f} | {cite} |")
    lines.append("")

    lines.append("### L0 -> L1 Derived Operational & Breaker Thresholds")
    lines.append("")
    lines.append("| L1 Bound | Derived Value | Ceiling / Role |")
    lines.append("| --- | --- | --- |")
    lines.append(
        f"| `lvm_thin_snapshot_rollback` | `{d.rollback_sla_sec}s` "
        + f"| `<= {d.rollback_sync_ceiling_sec}s` |"
    )
    lines.append(
        f"| `staging_clean_seed_reset` | `{d.staging_reset_sla_sec}s` "
        + f"| `<= {d.staging_reset_sync_ceiling_sec}s` |"
    )
    lines.append(
        f"| `ont_optical_cold_sync` | `{d.ont_cold_sync_sec}s` | `<= {d.ont_sync_ceiling_sec}s` |"
    )
    lines.append(
        f"| `human_async_interception` | `{d.recall_min_sec}s` "
        + f"| `<= {d.recall_sync_ceiling_sec}s` |"
    )
    lines.append(
        f"| `cold_host_rebuild_restore` | `{d.cold_restore_hours}h` | coupled to `R-003` |"
    )
    lines.append(f"| `transient_api_glitch` breaker `k` | `{d.retry_breaker_k}` | `p^k <= 0.1%` |")
    lines.append(
        f"| `backup_staging_footprint` | `{d.min_backup_disk_gib} GiB` | min `/srv/backup` |"
    )
    lines.append("")

    caps = ref_priors.get("component_capabilities") or {}
    if caps:
        lines.append("### Component Capability Intervals (`formal/pinned/priors.yaml`)")
        lines.append("")
        lines.append("| Capability | Component | Supported / Interval | Source |")
        lines.append("| --- | --- | --- | --- |")
        for cid, cdata in caps.items():
            sup = "yes" if cdata.get("supported") else "no (needs compensation)"
            min_v = cdata.get("min_version")
            max_v = cdata.get("max_version_exclusive")
            if min_v and max_v:
                spec = f"{sup}, `[{min_v}, {max_v})`"
            elif cdata.get("required_driver"):
                spec = f"{sup}, driver=`{cdata['required_driver']}`"
            else:
                spec = sup
            lines.append(
                f"| `{cid}` | `{cdata.get('component', '')}` | {spec} | {cdata['source_url']} |"
            )
        lines.append("")

    lines.append("## Universal Survival Theorems (`Fault & Laws & Not(Survival) == UNSAT`)")
    lines.append("")
    lines.append(
        "| Theorem | Scope | Premise | Proof | Active Laws in Core | "
        + "Drop-Law Counterexample Witness |"
    )
    lines.append("| --- | --- | --- | --- | --- | --- |")
    for tid, info in proof.theorem_proofs.items():
        scope = "advisory" if info["advisory"] else "enforced"
        premise_status = "UNSAT" if info["vacuous"] else "SAT"
        status = "PROVEN (UNSAT)" if info["proven"] else "FAILED"
        law_core = (
            ", ".join(f"`{lbl}`" for lbl in info["unsat_core"] if lbl.startswith("R-")) or "-"
        )
        drop_map = info.get("drop_witnesses") or {}
        if drop_map:
            drops = "; ".join(
                f"drop `{lid}`: {_fmt_witness(w_map, max_items=3)}"
                for lid, w_map in sorted(drop_map.items())
            )
        else:
            drops = "-"
        lines.append(f"| `{tid}` | {scope} | {premise_status} | {status} | {law_core} | {drops} |")
    lines.append("")

    lines.append("## Three-Hop Impact Closure")
    lines.append("")
    lines.append("| Target Law | `R_delta` | `MOD_delta` | `V_delta` |")
    lines.append("| --- | --- | --- | --- |")
    for law in all_laws:
        r_d, m_d, v_d = compute_impact(all_laws, law["id"])
        lines.append(f"| `{law['id']}` | {', '.join(r_d)} | {', '.join(m_d)} | {', '.join(v_d)} |")
    lines.append("")

    mods_doc = load_modules()
    active_statuses = {"Confirmed", "Proposal", "Deprecated-Pending"}
    lines.append("## Architectural Modules & Stratified Poset (`formal/pinned/modules.yaml`)")
    lines.append("")
    lines.append(
        "| Unit | Module | Stratum | Plane | Provides | Consumes | Enforces | Owned Paths |"
    )
    lines.append("| --- | --- | --- | --- | --- | --- | --- | --- |")
    strata = mods_doc.get("strata") or {}
    for u in mods_doc.get("units") or ():
        st = str(u["stratum"])
        plane = str((strata.get(st) or {}).get("plane") or "")
        provs = ", ".join(f"`{p}`" for p in (u.get("provides") or ()))
        cons = ", ".join(f"`{c}`" for c in (u.get("consumes") or ())) or "-"
        enfs = ", ".join(
            f"`{law['id']}`"
            for law in all_laws
            if law.get("status") in active_statuses
            and u["module"] in (law.get("enforced_by") or ())
        ) or "-"
        paths = ", ".join(f"`{p}`" for p in (u.get("owned_paths") or ()))
        lines.append(
            f"| `{u['id']}` | `{u['module']}` | `{st}` | `{plane}` "
            + f"| {provs} | {cons} | {enfs} | {paths} |"
        )
    lines.append("")

    spec_gates = spec_gates_by_law(ref_facts)
    lines.append("## Execution Milestones & Verification DAG (`formal/intent/milestones.yaml`)")
    lines.append("")
    lines.append("| Phase | Kind | Title | Goal |")
    lines.append("| --- | --- | --- | --- |")
    for pid, pdef in (ms_doc.get("phases") or {}).items():
        lines.append(f"| `{pid}` | `{pdef['kind']}` | {pdef['title']} | {pdef['goal']} |")
    lines.append("")
    lines.append("| Gate | Phase | Exec After | Delivers Modules | Verifies Laws | Status |")
    lines.append("| --- | --- | --- | --- | --- | --- |")
    for g in ms_doc.get("gates") or ():
        gid = str(g["id"])
        pre = ", ".join(f"`{p}`" for p in (g.get("exec_after") or ())) or "-"
        dmods = ", ".join(f"`{m}`" for m in (g.get("delivers_modules") or ()))
        vlaws = ", ".join(f"`{lid}`" for lid in sorted(spec_gates) if gid in spec_gates[lid]) or "-"
        g_status = "proposal" if g.get("proposal_law") else gate_reads.get(gid, "-")
        lines.append(
            f"| `{gid}` | `{g['phase']}` | {pre} | {dmods} | {vlaws} | {g_status} |"
        )
    lines.append("")
    return "\n".join(lines)
