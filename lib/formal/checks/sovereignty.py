"""Pure non-Z3 repository conformance checks for L0 sovereignty, trust root, and promotion."""

from __future__ import annotations

import json
import re
import subprocess
import tempfile
from pathlib import Path
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator, model_validator

from lib.formal.parsers import iter_shell_commands
from lib.formal.registry import register_check
from lib.formal.verify import Finding, VerifyContext, iter_repo_text_files
from lib.formal.world import EXPECTED_OWNER_HANDLE
from lib.hygiene import (
    validate_host_playbooks,
    validate_public_hygiene,
    validate_source_line_limits,
    validate_workflows,
)
from lib.ssot import (
    FOLLOW_MAIN_TIERS,
    PRODUCTION_PATH,
    PRODUCTION_PINNED_TIERS,
    REPO_ROOT,
    RETIRED_RUNNER_RE,
    machines_by_tier,
)

_BOT_FORBIDDEN_REFS = (
    "wangzitian0/dev_env",
    "op://infra3-worker/",
    "op://infra3-prod/",
    "op://infra3-staging/",
    ":9222",
)
_FOURTH_ACCOUNT_TOKENS = ("entry_email", "fourth_account", "op://infra3-entry")
_SCAN_SUFFIXES = frozenset({".yml", ".yaml", ".tf", ".py", ".sh"})


class _AppPin(BaseModel):
    version: str
    images: dict[str, str] = Field(min_length=1)

    @field_validator("version")
    @classmethod
    def _check_ver(cls, v: str) -> str:
        if not re.match(r"^v\d+\.\d+\.\d+\Z", v):
            raise ValueError("version must match vX.Y.Z")
        return v

    @field_validator("images")
    @classmethod
    def _check_digests(cls, imgs: dict[str, str]) -> dict[str, str]:
        for comp, digest in imgs.items():
            if not re.match(r"^sha256:[0-9a-f]{64}\Z", digest):
                raise ValueError(f"images.{comp} must be a sha256:<64-hex> digest")
        return imgs


class _ProductionPin(BaseModel):
    model_config = ConfigDict(extra="forbid")
    train: str
    iac: str
    apps: dict[str, _AppPin]

    @model_validator(mode="before")
    @classmethod
    def _reject_legacy_and_extra(cls, data: Any) -> Any:
        if isinstance(data, dict):
            if "hosts" in data:
                raise ValueError("legacy 'hosts' key is retired; use single 'iac' field (R-018)")
            extra = sorted(set(data) - {"train", "iac", "apps"})
            if extra:
                raise ValueError(f"unexpected keys: {extra}")
        return data

    @field_validator("train")
    @classmethod
    def _check_train(cls, v: str) -> str:
        if not re.match(r"^train-\d+\.\d+\.\d+\Z", v):
            raise ValueError(f"'train' must match train-X.Y.Z (got {v!r})")
        return v

    @field_validator("iac")
    @classmethod
    def _check_iac(cls, v: str) -> str:
        if not re.match(r"^[0-9a-f]{40}\Z", v):
            raise ValueError(f"'iac' must be a 40-char hex commit SHA (got {v!r})")
        return v


def _ancestry_target_ref(git_root: Path) -> str:
    for ref in ("refs/remotes/origin/main", "refs/heads/main", "HEAD"):
        chk = subprocess.run(
            ["git", "-C", str(git_root), "rev-parse", "--verify", "--quiet", ref],
            capture_output=True, text=True,
        )
        if chk.returncode == 0:
            return ref
    return "HEAD"


def validate_production_json(
    path: Path = PRODUCTION_PATH, *, repo_root: Path | None = None
) -> list[str]:
    if not path.is_file():
        return [f"missing {path}"]
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        return [f"invalid JSON in {path}: {exc}"]
    try:
        pin = _ProductionPin.model_validate(raw)
    except ValidationError as exc:
        return [
            f"production.json {'.'.join(str(x) for x in e['loc'])}: {e['msg']}"
            for e in exc.errors()
        ]
    git_root = (
        repo_root if repo_root is not None else (REPO_ROOT if path == PRODUCTION_PATH else None)
    )
    if git_root is not None and (git_root / ".git").exists():
        cat = subprocess.run(
            ["git", "-C", str(git_root), "cat-file", "-t", pin.iac],
            capture_output=True, text=True,
        )
        if cat.returncode != 0 or cat.stdout.strip() != "commit":
            return [f"production.json 'iac' commit {pin.iac} not found in git history"]
        target = _ancestry_target_ref(git_root)
        anc = subprocess.run(
            ["git", "-C", str(git_root), "merge-base", "--is-ancestor", pin.iac, target],
            capture_output=True, text=True,
        )
        if anc.returncode != 0:
            return [f"production.json 'iac' commit {pin.iac} is not an ancestor of {target}"]
    return []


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
    for rel, text in iter_repo_text_files(ctx.root, ("hosts/ubuntu102", "hosts/common", "scripts")):
        hits = [tok for tok in _BOT_FORBIDDEN_REFS if tok in text]
        if hits:
            leaked.append(f"{rel}:{hits}")
    findings.append(
        Finding(
            "PASS" if not leaked else "FAIL",
            "zero agent/prod/staging/chrome-CDP references in ubuntu102, common, or scripts"
            if not leaked
            else f"forbidden bot-sandbox credential/dev_env refs: {leaked}",
            gate="V-M2-01",
        )
    )
    # Enforce retired R-006 tombstone (no dedicated fourth entry-only Google account).
    entry_targets = [
        p
        for d in ("stacks", "hosts", "services", "scripts")
        if (ctx.root / d).is_dir()
        for p in sorted((ctx.root / d).rglob("*"))
        if p.is_file() and p.suffix.lower() in _SCAN_SUFFIXES
    ]
    if (ctx.root / "facts.yaml").is_file():
        entry_targets.append(ctx.root / "facts.yaml")
    entry_hits = []
    for p in entry_targets:
        low = p.read_text(encoding="utf-8", errors="ignore").lower()
        found = [t for t in _FOURTH_ACCOUNT_TOKENS if t in low]
        if found:
            entry_hits.append(f"{p.relative_to(ctx.root).as_posix()}:{found}")
    findings.append(
        Finding(
            "PASS" if not entry_hits else "FAIL",
            "zero dedicated fourth entry-account references across repo runtime artifacts"
            if not entry_hits
            else f"fourth entry-account reference(s) found: {entry_hits}",
            gate="V-M1-01",
        )
    )
    return findings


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
    runners = sorted(n for n in ctx.facts["machines"] if RETIRED_RUNNER_RE.match(n))
    wf_errs = validate_workflows(ctx.root) if (ctx.root / ".github" / "workflows").is_dir() else []
    check_hyg = ctx.root == REPO_ROOT or (ctx.root / "facts.yaml").is_file()
    hyg_errs = validate_public_hygiene(ctx.root, facts=ctx.facts) if check_hyg else []
    line_errs = (
        validate_source_line_limits(ctx.root)
        if (ctx.root == REPO_ROOT or (ctx.root / "lib").is_dir())
        else []
    )
    pb_errs = validate_host_playbooks(ctx.root) if (ctx.root / "hosts").is_dir() else []
    ok = (
        not count_err
        and not missing_co
        and not extra_co
        and not dup_co
        and not bad_owners
        and not runners
        and not wf_errs
        and not hyg_errs
        and not line_errs
        and not pb_errs
    )
    detail = (
        f"exact {len(req_co)} trust-root CODEOWNERS paths locked to {EXPECTED_OWNER_HANDLE}, "
        + "no retired runners, actions SHA-pinned, hygiene and line limits clean"
        if ok
        else f"trust-root errors: count={count_err} missing={missing_co} extra={extra_co} "
        + f"dups={dup_co} bad_owners={bad_owners} runners={runners} "
        + f"wf={wf_errs} hygiene={hyg_errs} lines={line_errs} playbooks={pb_errs}"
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
    pin_errs: list[str] = []
    allowed_follow = set(machines_by_tier(ctx.facts, FOLLOW_MAIN_TIERS))
    prod_pinned = set(machines_by_tier(ctx.facts, PRODUCTION_PINNED_TIERS))
    for name, m in (ctx.facts.get("machines") or {}).items():
        if not isinstance(m, dict):
            continue
        if m.get("follow") == "main" and name not in allowed_follow:
            pin_errs.append(
                f"machine {name!r} cannot set follow: main (must stay pinned by production.json)"
            )
        if name in prod_pinned and m.get("follow") is not None:
            pin_errs.append(f"production machine {name!r} must not set 'follow'")
    errs = [*prod_errs, *script_errs, *pin_errs]
    return [
        Finding(
            "PASS" if not errs else "FAIL",
            "production.json pins immutable 40-char .iac ancestor SHA "
            + "and ansible_pull_run.sh passes static + behavioral resolution checks"
            if not errs
            else f"R-018 violations: {errs}",
        )
    ]
