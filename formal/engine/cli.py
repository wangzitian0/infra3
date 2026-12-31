"""Command-line interface for the infra3 4-stage formal engine."""

from __future__ import annotations

import argparse
import json
import subprocess
from pathlib import Path

from formal.engine.assumptions import blocking
from formal.engine.design import check_proposal, load_design
from formal.engine.laws import (
    load_confirmed_laws,
    load_laws,
    load_proposals,
    load_ratchet,
    validate_law_files,
)
from formal.engine.ledger import Obligation, compare, dump, ledger_at, load_waivers, merge_base
from formal.engine.paths import DESIGN_PATH, FACTS_PATH, REPO_ROOT, WIKI_DIR, load_facts
from formal.engine.priors import load_priors
from formal.engine.prove import prove_laws
from formal.engine.verify import VerifyResult, verify_repo, verify_stack_plan
from formal.engine.wiki import render_wiki, wiki_summary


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


def _verify_tree() -> VerifyResult:
    return verify_repo(
        load_facts(FACTS_PATH), load_laws(), load_ratchet(), priors=load_priors()
    )


def _run_ledger() -> int:
    """Print the ledger. It is a report, so a broken obligation does not fail it."""
    print(dump(_verify_tree().obligations))
    return 0


def _run_ratchet(base_ref: str | None, head_obligations: list[Obligation] | None = None) -> int:
    base_ref = base_ref or merge_base()
    base = ledger_at(base_ref)
    if base is None:
        print(f"Ratchet: {base_ref} is older than the ledger, so nothing can fall back from it")
        return 0
    obligations = head_obligations if head_obligations is not None else _verify_tree().obligations
    regressions, gained = compare(base, obligations, load_waivers())
    print(f"Ratchet against {base_ref}: fell_back={len(regressions)} newly_proved={len(gained)}")
    for oid in gained:
        print(f"  PROVED: {oid}")
    for line in regressions:
        print(f"  ERROR (Ratchet): {line}")
    return 1 if regressions else 0


def _resolve_rev(ref: str) -> str:
    proc = subprocess.run(
        ["git", "-C", str(REPO_ROOT), "rev-parse", "--verify", f"{ref}^{{commit}}"],
        capture_output=True,
        text=True,
    )
    return proc.stdout.strip() if proc.returncode == 0 else ref


def _run_verify_result(
    deploy: bool = False, ledger_out: Path | None = None
) -> tuple[int, VerifyResult]:
    vr = _verify_tree()
    if ledger_out is not None:
        ledger_out.parent.mkdir(parents=True, exist_ok=True)
        ledger_out.write_text(dump(vr.obligations), encoding="utf-8")
    print(
        f"Verify passed={len(vr.passed_checks)} assumed={len(vr.assumed_checks)} "
        + f"cannot_tell={len(vr.unknown_checks)} "
        + f"assumed_facts={len(vr.assumed_facts)} "
        + f"pending_findings={len(vr.pending_findings)} hard_errors={len(vr.hard_errors)}"
    )
    for msg in vr.passed_checks:
        print(f"  PASS: {msg}")
    for msg in vr.assumed_checks:
        print(f"  ASSUMED: {msg}")
    for msg in vr.unknown_checks:
        print(f"  CANNOT TELL: {msg}")
    for msg in vr.pending_findings:
        print(f"  PENDING (not built): {msg}")
    for msg in vr.hard_errors:
        print(f"  ERROR (Verify): {msg}")
    for msg in vr.expired.values():
        print(f"  EXPIRED: {msg}")
    priority = {law["id"]: law["priority"] for law in load_laws()}
    blocked = blocking(vr.expired, vr.obligations, priority) if deploy else []
    for msg in blocked:
        print(f"  ERROR (Deploy): {msg}")
    return (1 if vr.hard_errors or blocked else 0), vr


def _run_verify(deploy: bool = False, ledger_out: Path | None = None) -> int:
    rc, _vr = _run_verify_result(deploy=deploy, ledger_out=ledger_out)
    return rc


def _run_design(path: Path) -> int:
    """Judge a design, proposed or committed. What the code has to change is not a failure."""
    vr = verify_repo(
        load_facts(FACTS_PATH), load_laws(), load_ratchet(), priors=load_priors(), design_path=path
    )
    report = vr.design
    if report is None:
        print("  ERROR (Design): this tree carries no design")
        return 1
    errors = list(report.errors)
    if path.resolve() != DESIGN_PATH.resolve():
        try:
            errors += check_proposal(load_design(path), load_design(DESIGN_PATH))
        except (OSError, ValueError) as exc:
            errors.append(str(exc))
    follows = sum(v.state == "proved" for v in report.verdicts)
    print(
        f"Design {path.name}: follows={follows} fails={len(report.verdicts) - follows} "
        + f"measured_from_code={len(report.measured)} code_to_change={len(report.code_gaps)}"
    )
    for err in errors:
        print(f"  ERROR (Design): {err}")
    for gap in report.code_gaps:
        print(f"  CODE TO CHANGE: {gap}")
    return 1 if errors else 0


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
    pages = render_wiki(
        load_confirmed_laws(), load_proposals(), load_ratchet(), priors=load_priors()
    )
    extra = sorted(
        path for path in (WIKI_DIR / "requirements").glob("*.md")
        if path.relative_to(WIKI_DIR).as_posix() not in pages
    )
    if check_only:
        stale = [
            name
            for name, text in pages.items()
            if not (WIKI_DIR / name).is_file()
            or (WIKI_DIR / name).read_text(encoding="utf-8") != text
        ]
        for name in [*stale, *(path.relative_to(WIKI_DIR).as_posix() for path in extra)]:
            print(f"{WIKI_DIR / name} is out of date; run python3 -m formal.engine render-wiki")
        if stale or extra:
            return 1
        print(f"OK: {WIKI_DIR / 'Requirements.md'} and its pages match formal/")
        return 0
    for name, text in pages.items():
        (WIKI_DIR / name).parent.mkdir(parents=True, exist_ok=True)
        (WIKI_DIR / name).write_text(text, encoding="utf-8")
    for path in extra:
        path.unlink()
    print(f"Generated {WIKI_DIR / 'Requirements.md'} and {len(pages) - 1} pages")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="4-stage formal engine for infra3.")
    sub = parser.add_subparsers(dest="cmd")
    sub.add_parser("prove", help="Run Z3 consistency, non-redundancy, and survival theorems.")
    p_verify = sub.add_parser("verify", help="Run Z3 repository conformance checks.")
    p_verify.add_argument(
        "--ledger-out", type=Path, help="Write computed obligation ledger JSON to this path."
    )
    p_check = sub.add_parser("check", help="Run both prove and verify.")
    p_check.add_argument(
        "--deploy",
        action="store_true",
        help="Also fail when a P0 requirement rests on an expired assumption.",
    )
    p_check.add_argument(
        "--check-wiki",
        dest="sub_check_wiki",
        action="store_true",
        help="Verify docs/wiki/Requirements.md reusing this run's proof result.",
    )
    p_check.add_argument(
        "--ratchet",
        action="store_true",
        help="Compare obligations against merge-base with origin/main.",
    )
    p_check.add_argument(
        "--ratchet-base",
        action="append",
        default=[],
        help="Compare obligations against this base commit (repeatable, deduplicated by SHA).",
    )
    p_check.add_argument(
        "--ledger-out", type=Path, help="Write computed obligation ledger JSON to this path."
    )
    p_wiki = sub.add_parser(
        "render-wiki", help="Render docs/wiki/Requirements.md and docs/wiki/requirements/."
    )
    p_wiki.add_argument(
        "--summary", action="store_true", help="Print the totals instead, which no page holds."
    )
    sub.add_parser("ledger", help="Print one state for each obligation as JSON.")
    p_ratchet = sub.add_parser("ratchet", help="Fail when an obligation fell back since --base.")
    p_ratchet.add_argument(
        "--base", help="Commit to compare the tree with; default: where it left origin/main"
    )
    p_design = sub.add_parser(
        "design", help="Judge a module design against the requirements, before its code exists."
    )
    p_design.add_argument("--design", type=Path, default=DESIGN_PATH, help="A proposed design file")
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
        help="Verify docs/wiki/Requirements.md matches formal/.",
    )
    args = parser.parse_args(argv)
    if args.cmd is None and args.check_wiki:
        return _cmd_render_wiki(check_only=True)
    if args.cmd == "render-wiki":
        if args.summary:
            print(
                wiki_summary(
                    load_confirmed_laws(), load_proposals(), load_ratchet(), priors=load_priors()
                ),
                end="",
            )
            return 0
        return _cmd_render_wiki(check_only=False)
    if args.cmd == "prove":
        return _run_prove()
    if args.cmd == "verify":
        return _run_verify(ledger_out=args.ledger_out)
    if args.cmd == "design":
        return _run_design(args.design)
    if args.cmd == "verify-plan":
        return _run_verify_plan(args.stack, args.plan_json)
    if args.cmd == "ledger":
        return _run_ledger()
    if args.cmd == "ratchet":
        return _run_ratchet(args.base)
    rc_p = _run_prove()
    rc_v, vr = _run_verify_result(
        getattr(args, "deploy", False), ledger_out=getattr(args, "ledger_out", None)
    )
    rc_w = 0
    want_wiki = bool(args.check_wiki or getattr(args, "sub_check_wiki", False))
    if args.cmd == "check" and want_wiki:
        rc_w = _cmd_render_wiki(check_only=True) if rc_p == 0 else 1
    rc_r = 0
    if args.cmd == "check" and (args.ratchet or args.ratchet_base):
        refs: list[str | None] = ([None] if args.ratchet else []) + list(args.ratchet_base)
        seen_shas: set[str] = set()
        for raw_ref in refs:
            eff_ref = raw_ref if raw_ref is not None else merge_base()
            resolved = _resolve_rev(eff_ref)
            if resolved in seen_shas:
                continue
            seen_shas.add(resolved)
            if _run_ratchet(raw_ref, head_obligations=vr.obligations) != 0:
                rc_r = 1
    return 0 if rc_p == 0 and rc_v == 0 and rc_w == 0 and rc_r == 0 else 1
