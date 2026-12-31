"""The page of the older model: an index, and one page for each requirement.

A requirement page holds what that requirement states and what its formulas read, and no committed
page holds a total, so changes to two requirements never write the same line. The totals and the
reading of each milestone step are `render-wiki --summary`."""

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
from formal.engine.ledger import WORDS, Obligation
from formal.engine.live import load_live_facts
from formal.engine.milestones import compute_gate_ancestors, load_milestones
from formal.engine.modules import load_modules
from formal.engine.paths import LIVE_FACTS_REL, REPO_ROOT, load_facts
from formal.engine.priors import load_priors
from formal.engine.registry import PREDICATES, SPECS
from formal.engine.requirements import Link, active_sentences, load_links, load_stories
from formal.engine.verify import VerifyResult, verify_repo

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
    return obligation.detail.replace("|", "\\|")[:160] or "-"


def _section(title: str, head: list[str], rows: list[list[str]], note: str = "") -> list[str]:
    """A table under a heading, or nothing when it has no row."""
    if not rows:
        return []
    lines = [f"## {title}", "", *([note, ""] if note else [])]
    lines += ["| " + " | ".join(head) + " |", "|" + " --- |" * len(head)]
    return [*lines, *("| " + " | ".join(cells) + " |" for cells in rows), ""]


def _sentence(text: str, size: int) -> str:
    return text[:size].replace("|", "\\|")


class _Board:
    """What one verification run found, read once for all pages."""

    def __init__(
        self,
        laws: list[dict[str, Any]],
        ratchet: dict[str, Any],
        priors: dict[str, Any],
        facts: dict[str, Any],
    ) -> None:
        self.vr, self.as_of = _judge(laws, ratchet, priors, facts)
        self.links, self.stories = load_links(), load_stories()
        self.texts = active_sentences(laws)
        self.registry, self.seen = load_assumptions(), load_confirmations()
        self.state = {o.id: o.state for o in self.vr.obligations}

    def rows(self, law_id: str) -> list[Link]:
        return [
            link
            for link in self.links.links.get(law_id) or ()
            if link.sentence in self.texts.get(law_id, {})
        ]


def _law_page(law: dict[str, Any], board: _Board) -> str:
    lid, vr = str(law["id"]), board.vr
    deps = ", ".join(law.get("depends_on") or ()) or "-"
    mods = ", ".join(law.get("enforced_by") or ()) or "-"
    lines = [
        "<!-- DO NOT EDIT: generated by python3 -m formal.engine render-wiki -->",
        "",
        f"# `{lid}` {law['title']}",
        "",
        f"`{law['status']}` · {law['priority']} · due at `{law.get('ratchet_at') or '-'}` · "
        + f"[Requirements](../Requirements.md) · [Proof board](../proof/{lid}.md)",
        "",
        f"Depends on: {deps} · Enforced by: {mods}",
    ]
    if law.get("status") == "Deprecated":
        lines.append(f"Tombstone: superseded by `{law.get('superseded_by', '-')}`")
    else:
        pred = str(law.get("predicate") or "-")
        pred_tag = f"`{pred}`" if pred in PREDICATES else "-"
        spec_tag = "unified Z3 spec" if lid in SPECS else "none"
        lines.append(f"Verification: predicate {pred_tag} · Repo check: {spec_tag}")
    if law.get("prior_refs"):
        lines.append(f"Priors: {', '.join(law['prior_refs'])}")
    if law.get("sources"):
        lines.append(f"Sources: {', '.join(law['sources'])}")
    lines.append("")
    lines += [f"{idx}. {clause}" for idx, clause in enumerate(law.get("clauses") or (), start=1)]
    lines.append("")

    waiting = [
        [f"`{s.id}`", s.story, "does not agree" if state == "violated" else s.verdict]
        for s in board.stories.stories
        if s.law == lid and (state := board.state.get(f"story:{s.id}")) != "proved"
    ]
    lines += _section(
        "Stories waiting for the owner",
        ["Story", "Situation", "Formulas say"],
        waiting,
        "Say for each one whether the situation is allowed. The verdict shown is what the "
        + "formulas say today.",
    )
    differ = [
        [
            f"{_sentence(board.texts[lid][link.sentence], 70)}…",
            link.missing or ("the whole sentence" if not link.clauses else ""),
            link.note,
        ]
        for link in board.rows(lid)
        if link.missing or link.note
    ]
    lines += _section(
        "Sentences and formulas that differ",
        ["Sentence", "Left out", "Note"],
        differ,
        "What the formulas of a sentence leave out, or ask beyond it.",
    )
    lines += _section(
        "Formulas that no sentence states",
        ["Formula", "Note"],
        [[f"`{u.clause}`", u.note] for u in board.links.unstated if u.clause.startswith(f"{lid}/")],
        "Each one needs a sentence, or has to go.",
    )

    clauses = [o for o in vr.obligations if o.kind == "clause" and o.law == lid]
    lines += _section(
        "Formulas",
        ["Step", "Formula", "State", "Rests on, or why"],
        [[f"`{o.gate}`", f"`{o.id}`", WORDS[o.state], _cell(o)] for o in clauses],
        "One state for each. `python3 -m formal.engine ledger` prints the same as JSON.",
    )
    if report := vr.design:
        design = [
            [
                f"`{v.gate}`",
                f"`{v.ref}`",
                "follows" if v.state == "proved" else WORDS[v.state],
                WORDS[board.state[f"design:{v.ref}"]],
            ]
            for v in sorted(report.verdicts, key=lambda v: (v.gate, v.ref))
            if v.ref.startswith(f"{lid}/")
        ]
        design += [
            ["-", f"`{ref}`", why, "-"]
            for ref, why in sorted(report.measured.items())
            if ref.startswith(f"{lid}/")
        ]
        lines += _section(
            "Module design",
            ["Step", "Formula", "From the design", "With the code"],
            design,
            "A formula follows when the axioms and the values of `formal/model/design.yaml` "
            + "alone prove it: `python3 -m formal.engine design --design <file>`.",
        )

    rested = sorted({r for o in clauses if o.state == "assumed" for r in o.rests_on})
    assumed = []
    for sym in (s for s in rested if s in board.registry):
        entry, seen = board.registry[sym], board.seen.get(sym)
        last = last_confirmed(entry, seen)
        due = f"{due_on(entry, seen)}"
        if board.state.get(f"assumption:{sym}") == "cannot_tell":
            due += " (overdue)"
        cells = [f"`{sym}`", entry.discharge, entry.how, f"#{entry.issue}"]
        assumed.append([*cells, last.isoformat() if last else "never", due])
    lines += _section(
        "Assumptions it rests on",
        ["Assumed fact", "Ends by", "How", "Issue", "Last confirmed", "Due"],
        assumed,
        'After the due date the assumption reads "cannot tell", and a promotion fails if a P0 '
        + "requirement rests on it.",
    )

    shown = [
        [
            f"`{entry.step}`",
            entry.approved_on.isoformat() if entry.approved_on else "not yet",
            _sentence(board.texts.get(lid, {}).get(digest, digest), 100),
        ]
        for entry in (vr.acceptance.steps if vr.acceptance else ())
        for law_id, digest in (ref.split("/") for ref in entry.shows)
        if law_id == lid
    ]
    lines += _section(
        "Milestone acceptance",
        ["Step", "Approved", "It has to show"],
        shown,
        "The owner approves what a step has to show by dating its list in "
        + "`formal/intent/acceptance.yaml`. An unapproved step reads assumed at best.",
    )
    return "\n".join(lines).rstrip("\n") + "\n"


def render_wiki(
    confirmed_laws: list[dict[str, Any]],
    proposals: list[dict[str, Any]],
    ratchet: dict[str, Any],
    priors: dict[str, Any] | None = None,
    facts: dict[str, Any] | None = None,
) -> dict[str, str]:
    """{path under docs/wiki: the text of that page}."""
    ref_priors = priors if priors is not None else load_priors()
    ref_facts = facts if facts is not None else load_facts()
    all_laws = [*confirmed_laws, *proposals]
    board = _Board(all_laws, ratchet, ref_priors, ref_facts)
    ms_doc = load_milestones()
    d = derive_l1_thresholds(ref_priors)

    lines = [
        "<!-- DO NOT EDIT: generated by python3 -m formal.engine render-wiki -->",
        "",
        "# Formal Requirements Matrix (`R-*` × `MOD-*` × `V-*`)",
        "",
        "The older model, being retired: the [proof board](Proof.md) replaces it. Each requirement "
        + "has its own page. The totals and what each milestone step reads are in the summary of "
        + "the [latest run on main](../../../../actions/workflows/ci.yml?query=branch%3Amain).",
        "",
        "## Confirmed & Deprecated Laws (`formal/intent/confirmed.yaml`)",
        "",
    ]
    for law in confirmed_laws:
        lid = str(law["id"])
        # The blank line lets git merge changes to neighbouring entries.
        lines += [f"- [`{lid}`](requirements/{lid}.md) {law['title']} (`{law['status']}`)", ""]
    if (report := board.vr.design) and (report.errors or report.code_gaps):
        lines += ["## Open conflicts", ""]
        lines += [f"- {text}" for text in [*report.errors, *report.code_gaps]]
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

    lines.append("## Execution Milestones & Verification DAG (`formal/intent/milestones.yaml`)")
    lines.append("")
    lines.append("| Phase | Kind | Title | Goal |")
    lines.append("| --- | --- | --- | --- |")
    for pid, pdef in (ms_doc.get("phases") or {}).items():
        lines.append(f"| `{pid}` | `{pdef['kind']}` | {pdef['title']} | {pdef['goal']} |")
    lines.append("")
    lines.append("| Gate | Phase | Exec After | Delivers Modules |")
    lines.append("| --- | --- | --- | --- |")
    for g in ms_doc.get("gates") or ():
        gid = str(g["id"])
        pre = ", ".join(f"`{p}`" for p in (g.get("exec_after") or ())) or "-"
        dmods = ", ".join(f"`{m}`" for m in (g.get("delivers_modules") or ()))
        lines.append(f"| `{gid}` | `{g['phase']}` | {pre} | {dmods} |")
    listed = {e.step for e in (board.vr.acceptance.steps if board.vr.acceptance else ())}
    if bare := sorted(set(report.covers if report else ()) - listed):
        steps = ", ".join(f"`{step}`" for step in bare)
        lines += ["", f"No requirement sentence says what these steps show: {steps}."]

    pages = {"Requirements.md": "\n".join(lines).rstrip("\n") + "\n"}
    for law in confirmed_laws:
        pages[f"requirements/{law['id']}.md"] = _law_page(law, board)
    return pages


def wiki_summary(
    confirmed_laws: list[dict[str, Any]],
    proposals: list[dict[str, Any]],
    ratchet: dict[str, Any],
    priors: dict[str, Any] | None = None,
    facts: dict[str, Any] | None = None,
) -> str:
    """The totals and what each milestone step reads, for the summary of a CI run."""
    ref_priors = priors if priors is not None else load_priors()
    ref_facts = facts if facts is not None else load_facts()
    board = _Board([*confirmed_laws, *proposals], ratchet, ref_priors, ref_facts)
    vr, milestones = board.vr, load_milestones()
    clauses = [o for o in vr.obligations if o.kind == "clause"]
    count = Counter(o.state for o in clauses)
    rows = [(law_id, link) for law_id in board.texts for link in board.rows(law_id)]
    judged = {
        (s.law, s.sentence)
        for s in board.stories.stories
        if board.state.get(f"story:{s.id}") == "proved"
    }
    stories_judged = sum(
        board.state.get(f"story:{s.id}") == "proved" for s in board.stories.stories
    )
    open_ones = [s for s in board.registry if board.state.get(f"assumption:{s}") != "proved"]
    overdue = sum(board.state.get(f"assumption:{s}") == "cannot_tell" for s in open_ones)
    never = sum(not last_confirmed(board.registry[s], board.seen.get(s)) for s in open_ones)
    lines = [
        "## Older model",
        "",
        "Formulas: " + " · ".join(f"{word}: {count[state]}" for state, word in WORDS.items()),
        "",
        f"Sentences: {len(rows)}. Confirmed by a judged story: "
        + f"{sum(not link.missing and (law, link.sentence) in judged for law, link in rows)}. "
        + f"Formulas miss a part: {sum(bool(x.clauses and x.missing) for _law, x in rows)}. "
        + f"Without a formula: {sum(not x.clauses for _law, x in rows)}.",
        f"Stories: {stories_judged} judged, {len(board.stories.stories) - stories_judged} waiting.",
        f"Assumptions open: {len(open_ones)}. Overdue: {overdue}. Never confirmed: {never}.",
        f"Assumed literals: {len(vr.assumed_facts)}, of which {len(vr.live_facts)} have a live "
        + f"reading. Judged as of {board.as_of}; `python3 -m formal.engine check` uses today's "
        + "date.",
        "",
        "### By milestone step",
        "",
        "| Step | Title | " + " | ".join(WORDS.values()) + " | Acceptance | Reads | Waits for |",
        "| --- | --- | " + " | ".join("---" for _ in WORDS) + " | --- | --- | --- |",
    ]
    reads = _step_reads(vr, milestones)
    ancestors = compute_gate_ancestors(milestones)
    for gate in milestones.get("gates") or ():
        gid = str(gate["id"])
        states = Counter(o.state for o in clauses if o.gate == gid)
        cells = " | ".join(str(states[state]) for state in WORDS)
        waits = sorted(p for p in ancestors.get(gid, ()) if reads.get(p) in _OPEN)
        shown = ", ".join(f"`{p}`" for p in waits) or "-"
        accept = board.state.get(f"step:{gid}")
        lines.append(
            f"| `{gid}` | {gate['title']} | {cells} | {WORDS[accept] if accept else '-'} | "
            f"{reads.get(gid, '-')} | {shown} |"
        )
    return "\n".join(lines) + "\n"
