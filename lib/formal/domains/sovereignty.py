"""Sovereignty, public-repo trust root, runner retirement, and promotion laws."""

from __future__ import annotations

import json
import subprocess
import tempfile
from pathlib import Path

import z3

from lib.formal.domains._parsers import iter_shell_commands
from lib.formal.registry import register_clauses, register_gate_b, register_predicate
from lib.formal.world import (
    EXPECTED_OWNER_HANDLE,
    ClauseSpec,
    GateBFinding,
    RepoCheckContext,
    SymbolicWorld,
    build_world,
)
from lib.ssot import REPO_ROOT, RETIRED_RUNNER_RE
from lib.validate import validate_production_json, validate_public_hygiene, validate_workflows

_BOT_FORBIDDEN_REFS = (
    "wangzitian0/dev_env",
    "op://infra3-worker/",
    "op://infra3-prod/",
    "op://infra3-staging/",
    ":9222",
)

register_clauses(
    "R-001",
    (
        ClauseSpec(1, "live_probe", "V-M1-01"),
        ClauseSpec(2, "live_probe", "V-M1-01"),
        ClauseSpec(3, "repo_ast", "V-M2-01"),
        ClauseSpec(4, "policy_axiom"),
        ClauseSpec(5, "live_probe", "V-M1-01"),
    ),
)
register_clauses(
    "R-007",
    (ClauseSpec(1, "repo_ast", "V-M2-01"),),
)
register_clauses(
    "R-017",
    (
        ClauseSpec(1, "live_probe", "V-M1-01"),
        ClauseSpec(2, "live_probe", "V-M1-01"),
        ClauseSpec(3, "repo_ast", "V-M1-01"),
        ClauseSpec(4, "repo_ast", "V-M1-01"),
        ClauseSpec(5, "repo_ast", "V-M1-01"),
    ),
)
register_clauses(
    "R-018",
    (
        ClauseSpec(1, "repo_ast", "V-M1-01"),
        ClauseSpec(2, "repo_ast", "V-M1-01"),
        ClauseSpec(3, "live_probe", "V-M1-01"),
    ),
)


@register_predicate("r001_sovereignty")
def r001_sovereignty(w: SymbolicWorld) -> z3.BoolRef:
    return z3.And(
        z3.Not(w.owner_cred_on_any_machine),
        w.ai_holds_infra_custody,
        z3.Not(w.bot_access_ai_or_prod_vault),
        z3.Not(w.bot_access_prod_or_backup_r2),
        z3.Not(w.bot_access_ops_shared_chrome),
        w.owner_pr_includes_causal_closure,
        w.owner_can_self_merge,
    )


@register_predicate("r007_no_pool_runner")
def r007_no_pool_runner(w: SymbolicWorld) -> z3.BoolRef:
    return z3.Not(w.pool_ci_runner_present)


@register_predicate("r017_public_repo_trust_root")
def r017_public_repo_trust_root(w: SymbolicWorld) -> z3.BoolRef:
    return z3.And(
        w.collaborators_only_pr,
        w.external_wf_approval_required,
        w.gh_prod_env_requires_owner_on_main,
        z3.Not(w.repo_secrets_hold_prod_creds),
        w.public_hygiene_clean,
        w.actions_sha_pinned,
        z3.Not(w.ai_can_weaken_own_gate),
    )


@register_predicate("r018_single_iac_promotion")
def r018_single_iac_promotion(w: SymbolicWorld) -> z3.BoolRef:
    return z3.And(
        z3.Not(w.main_merge_mutates_prod),
        w.single_iac_pointer,
        z3.Not(w.unapproved_main_facts_read),
        w.prod_uses_train_tag_and_dual_approval,
    )


@register_gate_b("R-001")
def check_r001(ctx: RepoCheckContext) -> list[GateBFinding]:
    required = {
        "/production.json",
        "/.github/CODEOWNERS",
        "/laws/confirmed.yaml",
        "/laws/priors.yaml",
        "/lib/",
    }
    missing = sorted(required - ctx.codeowners_paths)
    findings = [
        GateBFinding(
            "PASS" if not missing else "FAIL",
            "CODEOWNERS protects /production.json, /.github/CODEOWNERS, "
            + "/laws/confirmed.yaml, /laws/priors.yaml, and /lib/"
            if not missing
            else f"CODEOWNERS missing R-001 locks: {missing}",
            gate="V-M1-01",
        )
    ]
    leaked: list[str] = []
    for sub in ("hosts/ubuntu102", "hosts/common", "scripts"):
        base = ctx.root / sub
        if not base.exists():
            continue
        for p in sorted(base.rglob("*")):
            if not p.is_file():
                continue
            try:
                text = p.read_text(encoding="utf-8")
            except UnicodeDecodeError:
                continue
            hits = [tok for tok in _BOT_FORBIDDEN_REFS if tok in text]
            if hits:
                leaked.append(f"{p.relative_to(ctx.root).as_posix()}:{hits}")
    findings.append(
        GateBFinding(
            "PASS" if not leaked else "FAIL",
            "zero agent/prod/staging/chrome-CDP references in ubuntu102, common, or scripts"
            if not leaked
            else f"forbidden bot-sandbox credential/dev_env refs: {leaked}",
            gate="V-M2-01",
        )
    )
    return findings


@register_gate_b("R-017")
def check_r017(ctx: RepoCheckContext) -> list[GateBFinding]:
    req_co = set(ctx.laws_by_id["R-017"].get("required_codeowners") or ())
    gh_gov = ctx.priors["vendor_and_platform_priors"]["github_public_repo_governance"]
    expected_count = gh_gov["required_trust_root_codeowners_count"]
    count_err = (
        []
        if len(req_co) == expected_count
        else [f"CODEOWNERS count mismatch: law={len(req_co)} priors={expected_count}"]
    )
    actual_owners = ctx.codeowners_owners
    actual_paths = set(actual_owners)
    missing_co = sorted(req_co - actual_paths)
    extra_co = sorted(actual_paths - req_co)
    bad_owners = sorted(
        path
        for path, owners in actual_owners.items()
        if owners != (EXPECTED_OWNER_HANDLE,)
    )
    wf_errs = validate_workflows(ctx.root) if (ctx.root / ".github" / "workflows").is_dir() else []
    check_hyg = ctx.root == REPO_ROOT or (ctx.root / "facts.yaml").is_file()
    hyg_errs = validate_public_hygiene(ctx.root, facts=ctx.facts) if check_hyg else []
    ok = (
        not count_err
        and not missing_co
        and not extra_co
        and not bad_owners
        and not wf_errs
        and not hyg_errs
    )
    detail = (
        f"exact {len(req_co)} trust-root CODEOWNERS paths locked to {EXPECTED_OWNER_HANDLE}, "
        + "actions SHA-pinned, hygiene clean"
        if ok
        else f"trust-root errors: count={count_err} missing={missing_co} extra={extra_co} "
        + f"bad_owners={bad_owners} wf={wf_errs} hygiene={hyg_errs}"
    )
    return [GateBFinding("PASS" if ok else "FAIL", detail)]


def _check_ansible_pull_behavior(
    script: Path,
    production_path: Path,
    root: Path,
) -> list[str]:
    errs: list[str] = []
    if not (root / "facts.yaml").is_file() or not production_path.is_file():
        return errs
    try:
        prod = json.loads(production_path.read_text(encoding="utf-8"))
    except json.JSONDecodeError:
        return errs
    iac_sha = prod.get("iac")
    if not isinstance(iac_sha, str):
        return errs
    with tempfile.TemporaryDirectory() as td:
        tp = Path(td)
        (tp / "facts.yaml").write_bytes((root / "facts.yaml").read_bytes())
        (tp / "production.json").write_bytes(production_path.read_bytes())
        if (root / "lib" / "ssot.py").is_file():
            (tp / "lib").mkdir()
            (tp / "lib" / "__init__.py").write_text("", encoding="utf-8")
            (tp / "lib" / "ssot.py").write_bytes((root / "lib" / "ssot.py").read_bytes())
        for host, exp_ref in (("prod00", iac_sha), ("ubuntu102", "main")):
            proc = subprocess.run(
                ["bash", str(script), "--resolve-only", "--source-dir", str(tp), "--host", host],
                capture_output=True,
                text=True,
            )
            expected = f"host={host} ref={exp_ref} playbook=hosts/{host}/playbook.yml"
            if proc.returncode != 0 or proc.stdout.strip() != expected:
                errs.append(
                    f"ansible_pull_run.sh behavioral check failed for {host}: "
                    + f"rc={proc.returncode} out={proc.stdout.strip()!r} "
                    + f"err={proc.stderr.strip()!r}"
                )
    return errs


@register_gate_b("R-018")
def check_r018(ctx: RepoCheckContext) -> list[GateBFinding]:
    git_root = ctx.root if (ctx.root / ".git").exists() else None
    prod_errs = validate_production_json(ctx.production_path, repo_root=git_root)
    script = ctx.root / "scripts" / "ansible_pull_run.sh"
    script_errs: list[str] = []
    must_exist = ctx.root == REPO_ROOT or (ctx.root / "scripts").is_dir()
    if must_exist and not script.is_file():
        script_errs.append("missing required scripts/ansible_pull_run.sh")
    elif script.is_file():
        cmds = iter_shell_commands(script.read_text(encoding="utf-8"))
        flat_cmds = [" ".join(argv) for argv in cmds]
        if not any("[0-9a-f]{40}" in c for c in flat_cmds) and not any(
            "[0-9a-f]{40}" in ln
            for ln in script.read_text(encoding="utf-8").splitlines()
            if not ln.lstrip().startswith("#")
        ):
            script_errs.append("ansible_pull_run.sh missing active 40-char hex .iac validation")
        if not any(
            argv[0] == "git" and "checkout" in argv and "--quiet" in argv
            and "$iac_ref" in argv and "facts.yaml" in argv
            and "lib/__init__.py" in argv and "lib/ssot.py" in argv
            for argv in cmds
        ):
            script_errs.append(
                "ansible_pull_run.sh must check out facts.yaml, lib/__init__.py, "
                + "and lib/ssot.py from $iac_ref"
            )
        pull_cmds = [argv for argv in cmds if argv[0] == "ansible-pull"]
        if not pull_cmds:
            script_errs.append("ansible_pull_run.sh missing exec ansible-pull invocation")
        else:
            for argv in pull_cmds:
                tokens = set(argv)
                if "--full" not in tokens or "--clean" not in tokens:
                    script_errs.append("exec ansible-pull must pass --full --clean")
                if "-o" in tokens or "--only-if-changed" in tokens:
                    script_errs.append("exec ansible-pull must not pass -o/--only-if-changed")
                if "--verify-commit" in tokens:
                    script_errs.append("exec ansible-pull must not pass --verify-commit")
        if not prod_errs and not script_errs:
            script_errs.extend(_check_ansible_pull_behavior(script, ctx.production_path, ctx.root))
    errs = [*prod_errs, *script_errs]
    ok = not errs
    detail = (
        "production.json pins immutable 40-char .iac ancestor SHA "
        + "and ansible_pull_run.sh passes static + behavioral resolution checks"
        if ok
        else f"R-018 violations: {errs}"
    )
    return [GateBFinding("PASS" if ok else "FAIL", detail)]


@register_gate_b("R-007")
def check_r007(ctx: RepoCheckContext) -> list[GateBFinding]:
    runners = sorted(n for n in ctx.facts["machines"] if RETIRED_RUNNER_RE.match(n))
    runner_present = bool(runners)
    w7 = build_world("b7_")
    s7 = z3.Solver()
    s7.add(w7.pool_ci_runner_present == runner_present, r007_no_pool_runner(w7))
    ok = s7.check() == z3.sat
    detail = (
        "retired CI runners absent from facts.yaml"
        if not runner_present
        else f"retired CI runner(s) still present in facts.yaml: {runners}"
    )
    return [GateBFinding("PASS" if ok else "FAIL", detail)]
