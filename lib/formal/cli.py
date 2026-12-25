"""Command-line interface for the infra3 4-stage formal engine."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from lib.formal.laws import (
    load_confirmed_laws,
    load_laws,
    load_proposals,
    load_ratchet,
    validate_law_files,
)
from lib.formal.plan_verify import verify_stack_plan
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
        f"Verify passed={len(vr.passed_checks)} assumed={len(vr.assumed_checks)} "
        + f"assumed_facts={len(vr.assumed_facts)}/{vr.max_assumed_facts} "
        + f"pending_findings={len(vr.pending_findings)} hard_errors={len(vr.hard_errors)}"
    )
    for msg in vr.passed_checks:
        print(f"  PASS: {msg}")
    for msg in vr.assumed_checks:
        print(f"  ASSUMED: {msg}")
    for msg in vr.pending_findings:
        print(f"  PENDING (non-blocking until ratcheted): {msg}")
    for msg in vr.hard_errors:
        print(f"  ERROR (Verify): {msg}")
    return 0 if not vr.hard_errors else 1


def _run_verify_plan(stack: str, plan_json_path: Path) -> int:
    if not plan_json_path.is_file():
        print(f"  ERROR (Plan): missing plan JSON file {plan_json_path}")
        return 1
    try:
        plan_data = json.loads(plan_json_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        print(f"  ERROR (Plan): invalid plan JSON ({type(exc).__name__})")
        return 1
    res = verify_stack_plan(stack, plan_data)
    print(
        f"PlanVerify stack={res.stack} status={res.status} "
        + f"passed={len(res.passed_gates)} errors={len(res.errors)}"
    )
    for msg in res.passed_gates:
        print(f"  PASS: {msg}")
    for err in res.errors:
        prefix = "NOT_COVERED" if res.status == "NOT_COVERED" else "ERROR (Plan)"
        print(f"  {prefix}: {err}")
    if res.status == "PASS":
        return 0
    return 2 if res.status == "NOT_COVERED" else 1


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
    parser = argparse.ArgumentParser(description="4-stage formal engine for infra3.")
    sub = parser.add_subparsers(dest="cmd")
    sub.add_parser("prove", help="Run Z3 consistency, non-redundancy, and survival theorems.")
    sub.add_parser("verify", help="Run Z3 repository conformance checks.")
    sub.add_parser("check", help="Run both prove and verify.")
    sub.add_parser("render-wiki", help="Render docs/wiki/Requirements.md.")
    p_plan = sub.add_parser(
        "verify-plan", help="Verify a single stack's `tofu show -json` plan against its laws."
    )
    p_plan.add_argument(
        "--stack", required=True, help="Relative stack path (e.g. stacks/15-secrets/prod)"
    )
    p_plan.add_argument("--plan-json", required=True, type=Path, help="Path to private plan JSON")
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
    if args.cmd == "verify-plan":
        return _run_verify_plan(args.stack, args.plan_json)
    rc_p = _run_prove()
    rc_v = _run_verify()
    return 0 if rc_p == 0 and rc_v == 0 else 1
