"""Command-line interface for the infra3 3-pillar formal engine."""

from __future__ import annotations

import argparse

from lib.formal.laws import (
    load_confirmed_laws,
    load_laws,
    load_proposals,
    load_ratchet,
    validate_law_files,
)
from lib.formal.priors import load_priors
from lib.formal.prove import prove_laws
from lib.formal.verify import verify_repo
from lib.formal.wiki import render_wiki
from lib.formal.world import WIKI_PATH
from lib.ssot import FACTS_PATH, load_facts


def _run_prove() -> int:
    file_errs = validate_law_files()
    if file_errs:
        for err in file_errs:
            print(f"  ERROR (Law schema): {err}")
        return 1
    laws = load_laws()
    facts = load_facts(FACTS_PATH)
    priors = load_priors()
    pr = prove_laws(laws, facts=facts, priors=priors)
    proven_count = sum(1 for info in pr.theorem_proofs.values() if info["proven"])
    print(
        f"Proof consistent={pr.consistent} confirmed={len(pr.redundancy)} "
        + f"proposals={len(pr.proposal_checks)} "
        + f"theorems={proven_count}/{len(pr.theorem_proofs)}"
    )
    for notice in pr.advisory_notices:
        print(f"  ADVISORY: {notice}")
    for err in pr.errors:
        print(f"  ERROR (Proof): {err}")
    return 0 if pr.consistent and not pr.errors else 1


def _run_verify() -> int:
    laws = load_laws()
    ratchet = load_ratchet()
    facts = load_facts(FACTS_PATH)
    priors = load_priors()
    vr = verify_repo(facts, laws, ratchet, priors=priors)
    print(
        f"Verify passed={len(vr.passed_checks)} pending_findings={len(vr.pending_findings)} "
        + f"hard_errors={len(vr.hard_errors)}"
    )
    for msg in vr.passed_checks:
        print(f"  PASS: {msg}")
    for msg in vr.pending_findings:
        print(f"  PENDING (non-blocking until ratcheted): {msg}")
    for msg in vr.hard_errors:
        print(f"  ERROR (Verify): {msg}")
    return 0 if not vr.hard_errors else 1


def _cmd_render_wiki(check_only: bool) -> int:
    rendered = render_wiki(
        load_confirmed_laws(),
        load_proposals(),
        load_ratchet(),
        priors=load_priors(),
    )
    if check_only:
        if not WIKI_PATH.is_file():
            print(f"missing {WIKI_PATH}; run python3 -m lib.formal render-wiki")
            return 1
        actual = WIKI_PATH.read_text(encoding="utf-8")
        if actual != rendered:
            print(f"{WIKI_PATH} is out of date; run python3 -m lib.formal render-wiki")
            return 1
        print(f"OK: {WIKI_PATH} matches laws/")
        return 0
    WIKI_PATH.parent.mkdir(parents=True, exist_ok=True)
    WIKI_PATH.write_text(rendered, encoding="utf-8")
    print(f"Generated {WIKI_PATH}")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="3-pillar formal engine for infra3.")
    sub = parser.add_subparsers(dest="cmd")
    sub.add_parser("prove", help="Run Z3 consistency, non-redundancy, and survival theorems.")
    sub.add_parser("verify", help="Run non-Z3 repository conformance checks.")
    sub.add_parser("check", help="Run both prove and verify.")
    sub.add_parser("render-wiki", help="Render docs/wiki/Requirements.md.")
    parser.add_argument(
        "--check-wiki",
        action="store_true",
        help="Verify docs/wiki/Requirements.md matches laws/.",
    )
    args = parser.parse_args(argv)
    if args.check_wiki:
        return _cmd_render_wiki(check_only=True)
    if args.cmd == "render-wiki":
        return _cmd_render_wiki(check_only=False)
    if args.cmd == "prove":
        return _run_prove()
    if args.cmd == "verify":
        return _run_verify()
    rc_p = _run_prove()
    rc_v = _run_verify()
    return 0 if rc_p == 0 and rc_v == 0 else 1
