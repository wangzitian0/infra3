"""Pure non-Z3 repository conformance checks for L0 sovereignty, trust root, and promotion."""

from __future__ import annotations

import json
import subprocess
import tempfile
from pathlib import Path

from lib.formal.parsers import iter_shell_commands
from lib.formal.registry import register_check
from lib.formal.verify import Finding, VerifyContext
from lib.formal.world import EXPECTED_OWNER_HANDLE
from lib.ssot import REPO_ROOT, RETIRED_RUNNER_RE
from lib.validate import validate_production_json, validate_public_hygiene, validate_workflows

_BOT_FORBIDDEN_REFS = (
    "wangzitian0/dev_env",
    "op://infra3-worker/",
    "op://infra3-prod/",
    "op://infra3-staging/",
    ":9222",
)


@register_check("R-001")
def check_r001(ctx: VerifyContext) -> list[Finding]:
    required = {
        "/production.json",
        "/.github/CODEOWNERS",
        "/laws/confirmed.yaml",
        "/laws/priors.yaml",
        "/lib/",
    }
    missing = sorted(required - ctx.codeowners_paths)
    findings = [
        Finding(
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
        Finding(
            "PASS" if not leaked else "FAIL",
            "zero agent/prod/staging/chrome-CDP references in ubuntu102, common, or scripts"
            if not leaked
            else f"forbidden bot-sandbox credential/dev_env refs: {leaked}",
            gate="V-M2-01",
        )
    )
    return findings


@register_check("R-007")
def check_r007(ctx: VerifyContext) -> list[Finding]:
    runners = sorted(n for n in ctx.facts["machines"] if RETIRED_RUNNER_RE.match(n))
    return [
        Finding(
            "PASS" if not runners else "FAIL",
            "retired CI runners absent from facts.yaml"
            if not runners
            else f"retired CI runner(s) still present in facts.yaml: {runners}",
        )
    ]


@register_check("R-017")
def check_r017(ctx: VerifyContext) -> list[Finding]:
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
    dup_co = list(ctx.codeowners_duplicates)
    bad_owners = sorted(
        path for path, owners in actual_owners.items() if owners != (EXPECTED_OWNER_HANDLE,)
    )
    wf_errs = validate_workflows(ctx.root) if (ctx.root / ".github" / "workflows").is_dir() else []
    check_hyg = ctx.root == REPO_ROOT or (ctx.root / "facts.yaml").is_file()
    hyg_errs = validate_public_hygiene(ctx.root, facts=ctx.facts) if check_hyg else []
    ok = (
        not count_err
        and not missing_co
        and not extra_co
        and not dup_co
        and not bad_owners
        and not wf_errs
        and not hyg_errs
    )
    detail = (
        f"exact {len(req_co)} trust-root CODEOWNERS paths locked to {EXPECTED_OWNER_HANDLE}, "
        + "actions SHA-pinned, hygiene clean"
        if ok
        else f"trust-root errors: count={count_err} missing={missing_co} extra={extra_co} "
        + f"dups={dup_co} bad_owners={bad_owners} wf={wf_errs} hygiene={hyg_errs}"
    )
    return [Finding("PASS" if ok else "FAIL", detail)]


def _check_ansible_pull_behavior(script: Path, production_path: Path, root: Path) -> list[str]:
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


@register_check("R-018")
def check_r018(ctx: VerifyContext) -> list[Finding]:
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
    return [
        Finding(
            "PASS" if not errs else "FAIL",
            "production.json pins immutable 40-char .iac ancestor SHA "
            + "and ansible_pull_run.sh passes static + behavioral resolution checks"
            if not errs
            else f"R-018 violations: {errs}",
        )
    ]
