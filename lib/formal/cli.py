"""Command-line interface for the infra3 Z3 legislative solver."""

from __future__ import annotations

import argparse

from lib.formal.deadlocks import simulate_deadlocks
from lib.formal.engine import (
    check_laws,
    check_repo,
    load_confirmed_laws,
    load_laws,
    load_proposals,
    load_ratchet,
)
from lib.formal.priors import load_priors
from lib.formal.wiki import render_wiki
from lib.formal.world import WIKI_PILOT_PATH
from lib.ssot import FACTS_PATH, load_facts


def _cmd_check() -> int:
    laws = load_laws()
    ratchet = load_ratchet()
    facts = load_facts(FACTS_PATH)
    priors = load_priors()

    ga = check_laws(laws, facts=facts, priors=priors)
    proven_count = sum(1 for info in ga.fault_proofs.values() if info["proven"])
    print(
        f"Gate A consistent={ga.consistent} confirmed={len(ga.redundancy)} "
        + f"proposals={len(ga.proposal_checks)} "
        + f"fault_theorems={proven_count}/{len(ga.fault_proofs)}"
    )
    for notice in ga.advisory_notices:
        print(f"  ADVISORY: {notice}")
    for err in ga.errors:
        print(f"  ERROR (Gate A): {err}")

    gb = check_repo(facts, laws, ratchet, priors=priors)
    print(
        f"Gate B passed={len(gb.passed_checks)} pending_findings={len(gb.pending_findings)} "
        + f"hard_errors={len(gb.hard_errors)}"
    )
    for msg in gb.passed_checks:
        print(f"  PASS: {msg}")
    for msg in gb.pending_findings:
        print(f"  PENDING (non-blocking until ratcheted): {msg}")
    for msg in gb.hard_errors:
        print(f"  ERROR (Gate B): {msg}")

    return 0 if ga.consistent and not ga.errors and not gb.hard_errors else 1


def _cmd_simulate() -> int:
    sims = simulate_deadlocks(load_laws())
    all_caught = True
    for name, info in sims.items():
        print(f"{name}: caught={info['caught']} details={info}")
        if not info["caught"]:
            all_caught = False
    return 0 if all_caught else 1


def _cmd_render_wiki(check_only: bool) -> int:
    rendered = render_wiki(
        load_confirmed_laws(),
        load_proposals(),
        load_ratchet(),
        priors=load_priors(),
    )
    if check_only:
        if not WIKI_PILOT_PATH.is_file():
            print(f"missing {WIKI_PILOT_PATH}; run python3 -m lib.formal render-wiki")
            return 1
        actual = WIKI_PILOT_PATH.read_text(encoding="utf-8")
        if actual != rendered:
            print(f"{WIKI_PILOT_PATH} is out of date; run python3 -m lib.formal render-wiki")
            return 1
        print(f"OK: {WIKI_PILOT_PATH} matches laws/")
        return 0
    WIKI_PILOT_PATH.parent.mkdir(parents=True, exist_ok=True)
    WIKI_PILOT_PATH.write_text(rendered, encoding="utf-8")
    print(f"Generated {WIKI_PILOT_PATH}")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Z3 legislative solver for infra3.")
    sub = parser.add_subparsers(dest="cmd")
    sub.add_parser("check", help="Run Gate A (laws/proposals) and Gate B (live repo) checks.")
    sub.add_parser("simulate-deadlocks", help="Run adversarial deadlock probes.")
    sub.add_parser("render-wiki", help="Render docs/wiki/Requirements-Pilot.md.")
    parser.add_argument(
        "--check-wiki",
        action="store_true",
        help="Verify docs/wiki/Requirements-Pilot.md matches laws/.",
    )
    args = parser.parse_args(argv)
    if args.check_wiki:
        return _cmd_render_wiki(check_only=True)
    if args.cmd == "simulate-deadlocks":
        return _cmd_simulate()
    if args.cmd == "render-wiki":
        return _cmd_render_wiki(check_only=False)
    return _cmd_check()
