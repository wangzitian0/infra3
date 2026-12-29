"""Stage 1 extractor for CI plan gate, exhaustive dependency closure, and PR-head binding."""

from __future__ import annotations

import json
import os
import re
import subprocess
from pathlib import Path
from typing import Any

from formal.engine.modules import resolve_path_owner
from formal.engine.registry import RepoIR
from formal.model.extractors.env_workflow import local_workflow
from formal.model.parsers import load_hcl_file, strict_yaml_load, walk_hcl_tokens

__all__ = ["extract_ci_gate_facts"]

_NON_OPERATIONAL_FILES = frozenset(
    {"LICENSE", "README.md", ".envrc", ".gitattributes", ".gitignore"}
)
_NON_OPERATIONAL_PREFIXES = ("docs/", "tests/", ".vscode/")
_SHA_PIN_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_./-]+@[0-9a-f]{40}\Z")
_DOCKER_DIGEST_RE = re.compile(r"^docker://[^\s@]+@sha256:[0-9a-f]{64}\Z")
_PROD_STACK_DIRS = (
    "stacks/10-base",
    "stacks/10-base/nodes",
    "stacks/15-secrets/prod",
    "stacks/20-platform",
    "stacks/30-apps/production",
)
_FORMAL_ROOT_PATHS = ("pyproject.toml", "facts.yaml", "names.json", "formal", "lib")
_FORBIDDEN_CI_CREDS = ("PROXMOX_", "PVE_", "TF_VAR_pve_", "RESCUE_")
_GREP_TRIGGER_RE = re.compile(r"grep\s+-qE\s+'([^']+)'[^\n]*\n\s*prod_pr_plan=\"true\"")
_GREP_PIN_RE = re.compile(r"grep\s+-qE\s+'([^']+)'[^\n]*\n\s*prod_pin_changed=\"true\"")
_PATH_MOD_REF_RE = re.compile(r"\$\{path\.module\}/([^\"'\s),}]+)")
_REPO_PREFIXES = (
    "stacks/",
    "modules/",
    "services/",
    "hosts/",
    "scripts/",
    "formal/",
    "lib/",
    ".github/",
)
_REPO_ROOT_FILES = frozenset({"facts.yaml", "names.json", "production.json", "pyproject.toml"})


_CACHE_DIRS = frozenset(
    {"__pycache__", ".terraform", ".git", ".ruff_cache", ".pytest_cache", ".mypy_cache"}
)


def _iter_tracked_files(root: Path) -> list[str]:
    if (root / ".git").exists():
        proc = subprocess.run(
            ["git", "-C", str(root), "ls-files"],
            capture_output=True,
            text=True,
            check=False,
        )
        if proc.returncode == 0:
            return sorted(proc.stdout.splitlines())
    out: list[str] = []
    for p in sorted(root.rglob("*")):
        if not p.is_file():
            continue
        parts = p.relative_to(root).parts
        if any(part in _CACHE_DIRS or part.endswith(".egg-info") for part in parts):
            continue
        out.append(p.relative_to(root).as_posix())
    return out


def _collect_workflow_uses(node: Any, out: list[str]) -> None:
    if isinstance(node, dict):
        uses = node.get("uses")
        if isinstance(uses, str):
            out.append(uses.strip())
        for v in node.values():
            _collect_workflow_uses(v, out)
    elif isinstance(node, list):
        for item in node:
            _collect_workflow_uses(item, out)


def _check_workflows_hygiene(root: Path, errs: list[str]) -> tuple[bool, bool]:
    wf_dir = root / ".github" / "workflows"
    act_dir = root / ".github" / "actions"
    if not wf_dir.is_dir():
        errs.append("missing .github/workflows directory")
        return False, True
    wf_files = [p for p in wf_dir.glob("*") if p.is_file() and p.suffix in {".yml", ".yaml"}]
    act_files = (
        [p for p in act_dir.rglob("*") if p.is_file() and p.name in {"action.yml", "action.yaml"}]
        if act_dir.is_dir()
        else []
    )
    sha_ok = True
    has_pve_or_rescue = False
    for wf in sorted([*wf_files, *act_files]):
        rel = wf.relative_to(root).as_posix()
        raw = wf.read_text(encoding="utf-8")
        yerrs: list[str] = []
        try:
            doc = strict_yaml_load(raw, wf.name, yerrs)
        except Exception as exc:
            errs.append(f"{rel}: {exc}")
            sha_ok = False
            continue
        if yerrs:
            errs.extend(f"{rel}: {e}" for e in yerrs)
            sha_ok = False
        uses_list: list[str] = []
        _collect_workflow_uses(doc, uses_list)
        for u in uses_list:
            if u.startswith("./"):
                continue
            if u.startswith("docker://"):
                if not _DOCKER_DIGEST_RE.fullmatch(u):
                    sha_ok = False
                    errs.append(f"{rel}: unpinned docker action {u!r}")
                continue
            if not _SHA_PIN_RE.fullmatch(u):
                sha_ok = False
                errs.append(f"{rel}: unpinned action {u!r}")
        for tok in _FORBIDDEN_CI_CREDS:
            if re.search(rf"\bsecrets\.{re.escape(tok)}", raw):
                has_pve_or_rescue = True
                errs.append(f"{rel}: forbidden secret prefix {tok!r}")
    return sha_ok, has_pve_or_rescue


def _collect_tf_dep_paths(root: Path, errs: list[str]) -> set[str]:
    deps: set[str] = set()
    for stack_rel in _PROD_STACK_DIRS:
        sdir = root / stack_rel
        if not sdir.is_dir():
            continue
        for tf in sorted(sdir.glob("*.tf")):
            rel_tf = tf.relative_to(root).as_posix()
            deps.add(rel_tf)
            try:
                ast = load_hcl_file(tf)
            except Exception as exc:
                errs.append(f"{rel_tf}: HCL parse failed: {exc}")
                continue
            for mod_blk in (ast.get("module") or ()) if isinstance(ast, dict) else ():
                if not isinstance(mod_blk, dict):
                    continue
                for body in mod_blk.values():
                    src = body.get("source") if isinstance(body, dict) else None
                    if isinstance(src, str) and src.startswith("."):
                        norm = os.path.normpath((tf.parent / src).relative_to(root).as_posix())
                        if not norm.startswith(".."):
                            target = root / norm
                            if target.is_dir():
                                deps.add(f"{norm}/main.tf")
                            else:
                                deps.add(norm)
            for tok in walk_hcl_tokens(ast):
                for m in _PATH_MOD_REF_RE.finditer(tok):
                    ref = m.group(1)
                    if "${" in ref:
                        continue
                    norm = os.path.normpath((tf.parent / ref).relative_to(root).as_posix())
                    if not norm.startswith(".."):
                        target = root / norm
                        deps.add(f"{norm}/__dep__" if target.is_dir() else norm)
                stripped = tok.strip().strip('"').strip("'")
                if stripped in _REPO_ROOT_FILES or stripped.startswith(_REPO_PREFIXES):
                    if "${" not in stripped and (root / stripped).exists():
                        deps.add(stripped)
    return deps


def _check_plan_closure_and_gates(
    root: Path, mods_doc: dict[str, Any], errs: list[str]
) -> tuple[bool, bool, bool, bool]:
    # 1. Exhaustive operational file partition check across git ls-files.
    partition_ok = True
    for rel in _iter_tracked_files(root):
        if rel in _NON_OPERATIONAL_FILES or rel.startswith(_NON_OPERATIONAL_PREFIXES):
            continue
        owner, winners = resolve_path_owner(rel, mods_doc)
        if owner is None:
            partition_ok = False
            errs.append(f"unowned_or_ambiguous_file:{rel}:{winners}")

    iac_wf = root / ".github" / "workflows" / "iac.yml"
    if not iac_wf.is_file():
        errs.append("missing .github/workflows/iac.yml")
        return False, False, True, False
    iac_raw = iac_wf.read_text(encoding="utf-8")
    yerrs: list[str] = []
    wf = strict_yaml_load(iac_raw, "iac.yml", yerrs)
    errs.extend(yerrs)
    if not isinstance(wf, dict):
        errs.append("iac.yml must parse to a YAML mapping")
        return False, False, True, False

    on_blk = wf.get("on") if "on" in wf else wf.get(True)
    pr_blk = on_blk.get("pull_request") if isinstance(on_blk, dict) else None
    pr_unfiltered = isinstance(on_blk, dict) and "pull_request" in on_blk and not (
        isinstance(pr_blk, dict) and pr_blk.get("paths")
    )
    if not pr_unfiltered:
        errs.append("iac.yml on.pull_request must not use paths filter (iac_gate must always run)")

    jobs = wf.get("jobs") if isinstance(wf.get("jobs"), dict) else {}
    val_job = jobs.get("validate") if isinstance(jobs.get("validate"), dict) else {}
    val_run = "\n".join(
        str(s.get("run") or "") for s in (val_job.get("steps") or ()) if isinstance(s, dict)
    )

    # The plan job may call a local workflow: judge the steps that it runs there.
    raw_plan_job = jobs.get("plan_production_pr")
    plan_job = raw_plan_job if isinstance(raw_plan_job, dict) else {}
    called = local_workflow(root, plan_job.get("uses"))
    plan_jobs = [plan_job, *((called or {}).get("jobs") or {}).values()]
    plan_run = "\n".join(
        str(s.get("run") or "")
        for j in plan_jobs
        if isinstance(j, dict)
        for s in (j.get("steps") or ())
        if isinstance(s, dict)
    )

    # 2. Extract prod_pr_plan regex and verify closure over all stack/AST/formal_root deps.
    m_trig = _GREP_TRIGGER_RE.search(val_run)
    closure_ok = partition_ok and pr_unfiltered and m_trig is not None
    if m_trig is None:
        errs.append("iac.yml validate job missing grep -qE '...' setting prod_pr_plan=\"true\"")
    else:
        trig_re = re.compile(m_trig.group(1))
        deps = _collect_tf_dep_paths(root, errs)
        deps.update(_FORMAL_ROOT_PATHS)
        deps.update(
            {
                "production.json",
                "formal/pinned/ratchet.yaml",
                "formal/model/plan_verify.py",
                ".github/actions/iac/run_iac_stack.sh",
                ".github/actions/iac/tfcmt.yaml",
                ".github/workflows/iac.yml",
            }
        )
        if called:
            deps.add(str(plan_job["uses"]).removeprefix("./"))
        for dep in sorted(deps):
            probe = f"{dep}/x" if dep in {"formal", "lib"} else dep
            if not trig_re.search(probe):
                closure_ok = False
                errs.append(f"iac.yml prod_pr_plan regex misses dependency {dep!r}")

    for req_tok in _FORMAL_ROOT_PATHS:
        if req_tok not in plan_run:
            closure_ok = False
            errs.append(f"iac.yml plan_production_pr formal_root missing {req_tok!r}")

    # 3. Verify iac_gate fails closed and plan_production_pr does not silently skip without secrets.
    gate_job = jobs.get("iac_gate") if isinstance(jobs.get("iac_gate"), dict) else {}
    raw_needs = gate_job.get("needs")
    gate_needs = set(raw_needs) if isinstance(raw_needs, list) else set()
    gate_if = str(gate_job.get("if") or "")
    gate_run = "\n".join(
        str(s.get("run") or "") for s in (gate_job.get("steps") or ()) if isinstance(s, dict)
    )
    gate_ok = (
        {"validate", "plan_production_pr"} <= gate_needs
        and "always()" in gate_if
        and "pull_request" in gate_if
        and "secrets." not in gate_run
        and 'VALIDATE_RESULT" != "success"' in gate_run
        and 'PROD_PR_PLAN" = "true"' in gate_run
        and 'PLAN_RESULT" != "success"' in gate_run
        and "ready=false" not in plan_run
    )
    if not gate_ok:
        errs.append(
            "iac.yml iac_gate missing fail-closed checks or plan_production_pr allows secret skip"
        )

    # 4. Verify push without production.json pin never runs jobs.production.
    prod_job = jobs.get("production") if isinstance(jobs.get("production"), dict) else {}
    prod_if = str(prod_job.get("if") or "")
    pin_matches = [m.group(1) for m in _GREP_PIN_RE.finditer(val_run)]
    pin_strict = bool(pin_matches) and all(pat == r"^production\.json$" for pat in pin_matches)
    push_unpinned = not (
        "refs/heads/main" in prod_if
        and "needs.validate.outputs.prod_pin_changed == 'true'" in prod_if
        and pin_strict
    )
    if push_unpinned:
        errs.append(
            "iac.yml jobs.production push guard does not strictly require production.json pin"
        )

    # 5. Verify all 5 production stacks verify PR-head + iac changeset match before apply.
    prod_steps = [s for s in (prod_job.get("steps") or ()) if isinstance(s, dict)]
    recheck_ok = True
    for stack_rel in _PROD_STACK_DIRS:
        matched = [
            s
            for s in prod_steps
            if f"apply {stack_rel} " in str(s.get("run") or "")
        ]
        if len(matched) != 1:
            recheck_ok = False
            errs.append(
                f"iac.yml jobs.production expected 1 apply step for {stack_rel}, got {len(matched)}"
            )
            continue
        rtxt = str(matched[0].get("run") or "")
        if 'REQUIRE_PR_CHANGESET_MATCH="1"' not in rtxt or 'GITHUB_COMMIT_SHA="$SHA"' not in rtxt:
            recheck_ok = False
            errs.append(f"iac.yml jobs.production apply for {stack_rel} missing PR changeset check")

    if "github.event.pull_request.head.sha" not in json.dumps(plan_jobs) or (
        "PR_HEAD_SHA=" not in plan_run
    ):
        recheck_ok = False
        errs.append(
            "iac.yml plan_production_pr must bind PR_HEAD_SHA from "
            "github.event.pull_request.head.sha"
        )
    tfcmt_path = root / ".github" / "actions" / "iac" / "tfcmt.yaml"
    wrapper_path = root / ".github" / "actions" / "iac" / "run_iac_stack.sh"
    tfcmt_txt = tfcmt_path.read_text(encoding="utf-8") if tfcmt_path.is_file() else ""
    wrap_txt = wrapper_path.read_text(encoding="utf-8") if wrapper_path.is_file() else ""
    if "head=`{{.Vars.pr_head_sha}}` iac=`{{.Vars.bind_sha}}`" not in tfcmt_txt:
        recheck_ok = False
        errs.append("tfcmt.yaml missing head=<pr_head_sha> iac=<bind_sha> binding")
    if 'head=`" + $head + "` iac=`" + $iac + "`' not in wrap_txt or "pr_head_sha:" not in wrap_txt:
        recheck_ok = False
        errs.append("run_iac_stack.sh missing dual head+iac changeset verification")

    return closure_ok, gate_ok, push_unpinned, recheck_ok


def extract_ci_gate_facts(
    ir: RepoIR, root: Path, facts: dict[str, Any], mods_doc: dict[str, Any]
) -> None:
    """Populate R-017/R-018 CI plan-gate, dependency-closure, and PR-head binding facts."""
    del facts
    has_iac = (root / ".github" / "workflows" / "iac.yml").is_file()
    if not has_iac and not (root / "stacks").is_dir():
        reason = "minimal synthetic root omits .github/workflows/iac.yml and stacks/ (R-017, R-018)"
        ir.assume("actions_sha_pinned", True, reason)
        ir.assume("ci_holds_rescue_or_pve_creds", False, reason)
        ir.assume("plan_deps_covered_by_pr_trigger", True, reason)
        ir.assume("iac_gate_fails_unless_plan_succeeds", True, reason)
        ir.assume("push_without_pin_runs_prod_job", False, reason)
        ir.assume("apply_rechecks_approved_pr_head_plan", True, reason)
        ir.assume("gh_ruleset_requires_ci_and_iac_gate", True, reason)
        return
    b = ir.scalar_bindings
    errs: list[str] = []
    sha_ok, has_pve_or_rescue = _check_workflows_hygiene(root, errs)
    closure_ok, gate_ok, push_unpinned, recheck_ok = _check_plan_closure_and_gates(
        root, mods_doc, errs
    )
    b["actions_sha_pinned"] = sha_ok
    b["ci_holds_rescue_or_pve_creds"] = has_pve_or_rescue
    b["plan_deps_covered_by_pr_trigger"] = closure_ok
    b["iac_gate_fails_unless_plan_succeeds"] = gate_ok
    b["push_without_pin_runs_prod_job"] = push_unpinned
    b["apply_rechecks_approved_pr_head_plan"] = recheck_ok
    ir.assume(
        "gh_ruleset_requires_ci_and_iac_gate",
        True,
        "GitHub ruleset required_status_checks {ci, iac_gate} managed via GitHub API (R-017)",
    )
    if errs:
        existing_17 = ir.fail_context.get(("R-017", "V-M1-01"))
        msg = f"CI gate/closure errors: {errs}"
        ir.fail_context[("R-017", "V-M1-01")] = f"{existing_17}; {msg}" if existing_17 else msg
        existing_18 = ir.fail_context.get(("R-018", "V-M1-01"))
        ir.fail_context[("R-018", "V-M1-01")] = f"{existing_18}; {msg}" if existing_18 else msg
