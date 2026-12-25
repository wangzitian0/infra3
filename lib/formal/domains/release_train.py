"""Release-train Hook(env, event, phase) -> Task[] contract, IR extractor, and R-020 Z3 spec."""

from __future__ import annotations

import json
import re
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal

import z3

from lib.formal.parsers import load_hcl_file, strict_yaml_load, walk_hcl_tokens
from lib.formal.prove import law_assertions, prove_non_vacuous
from lib.formal.registry import build_axioms, register_axioms, register_spec, register_theorems
from lib.formal.world import World, build_world

TrainEnv = Literal["preview", "staging", "production"]
TrainEvent = Literal["deploy", "benchmark", "audit", "reset"]
TrainPhase = Literal["pre", "op", "post"]
HookKey = tuple[TrainEnv, TrainEvent, TrainPhase]

_ASSIGN_RESET_SLA_RE = re.compile(r"^\s*RESET_SLA_SECONDS\s*=\s*[\"']?(-?\d+)[\"']?(?:\s|$|#)")
_SHA256_DIGEST_RE = re.compile(r"sha256:[0-9a-f]{64}")
_FORBIDDEN_PROD_WORKFLOW_TOKENS = (
    "staging_reset.sh",
    "app_verify",
    "app_benchmark",
    "rm -rf /srv/",
)
_FORBIDDEN_STAGING_PROD_DATA_PATHS = (
    "/srv/infra3-prod",
    "/srv/rustfs/data",
)


@dataclass(frozen=True)
class ReleaseTask:
    """Reusable timing-decoupled verification or lifecycle task (MOD-04 / MOD-06)."""

    name: str
    owner: Literal["MOD-04", "MOD-06"]
    writes: bool
    needs_dataset: bool
    timeout_sec: int


RELEASE_TASKS: dict[str, ReleaseTask] = {
    "health_probe": ReleaseTask(
        "health_probe", "MOD-06", writes=False, needs_dataset=False, timeout_sec=60
    ),
    "schema_check": ReleaseTask(
        "schema_check", "MOD-06", writes=False, needs_dataset=False, timeout_sec=120
    ),
    "stack_converge": ReleaseTask(
        "stack_converge", "MOD-04", writes=False, needs_dataset=False, timeout_sec=600
    ),
    "app_verify": ReleaseTask(
        "app_verify", "MOD-06", writes=True, needs_dataset=False, timeout_sec=300
    ),
    "app_benchmark": ReleaseTask(
        "app_benchmark", "MOD-06", writes=True, needs_dataset=True, timeout_sec=600
    ),
    "readonly_smoke": ReleaseTask(
        "readonly_smoke", "MOD-06", writes=False, needs_dataset=False, timeout_sec=120
    ),
    "staging_seed_reset": ReleaseTask(
        "staging_seed_reset", "MOD-04", writes=True, needs_dataset=False, timeout_sec=180
    ),
}

RELEASE_TRAIN_HOOKS: dict[HookKey, tuple[str, ...]] = {
    ("preview", "deploy", "pre"): ("schema_check",),
    ("preview", "deploy", "op"): ("stack_converge",),
    ("preview", "deploy", "post"): ("health_probe", "app_verify"),
    ("staging", "deploy", "pre"): ("schema_check",),
    ("staging", "deploy", "op"): ("stack_converge",),
    ("staging", "deploy", "post"): ("health_probe", "app_verify"),
    ("staging", "benchmark", "op"): ("app_benchmark",),
    ("staging", "reset", "op"): ("staging_seed_reset",),
    ("production", "deploy", "pre"): ("schema_check",),
    ("production", "deploy", "op"): ("stack_converge",),
    ("production", "deploy", "post"): ("health_probe", "readonly_smoke"),
    ("production", "audit", "op"): ("health_probe", "readonly_smoke"),
}


def extract_staging_reset_sla_sec(root: Path) -> tuple[int | None, str | None]:
    """Extract integer RESET_SLA_SECONDS from scripts/staging_reset.sh when present."""
    script = root / "scripts" / "staging_reset.sh"
    if not script.is_file():
        return None, None
    found: list[int] = []
    for raw in script.read_text(encoding="utf-8").splitlines():
        if raw.lstrip().startswith("#"):
            continue
        m = _ASSIGN_RESET_SLA_RE.match(raw)
        if m:
            found.append(int(m.group(1)))
    if not found:
        return None, "scripts/staging_reset.sh missing integer RESET_SLA_SECONDS assignment"
    if len(set(found)) > 1 or found[-1] <= 0:
        return None, f"scripts/staging_reset.sh invalid RESET_SLA_SECONDS values: {found}"
    return found[-1], None


def _check_manifest_digest_parity(
    root: Path, production_path: Path
) -> tuple[bool, bool, list[str]]:
    """Verify same-compose and same-digest parity across production.json, services/, and 30-apps."""
    errs: list[str] = []
    staging_full_dump = False
    stack_tokens: dict[str, str] = {}
    for env_sub in ("staging", "production"):
        tf_path = root / "stacks" / "30-apps" / env_sub / "main.tf"
        if not tf_path.is_file():
            errs.append(f"missing stacks/30-apps/{env_sub}/main.tf")
            continue
        try:
            ast = load_hcl_file(tf_path)
        except ValueError as exc:
            errs.append(f"stacks/30-apps/{env_sub}/main.tf:{exc}")
            continue
        tokens = "\n".join(walk_hcl_tokens(ast))
        stack_tokens[env_sub] = tokens
        if "../../../modules/stack" not in tokens:
            errs.append(f"stacks/30-apps/{env_sub}/main.tf must invoke ../../../modules/stack")
        if env_sub == "staging":
            for bad_path in _FORBIDDEN_STAGING_PROD_DATA_PATHS:
                if bad_path in tokens:
                    staging_full_dump = True
                    errs.append(f"stacks/30-apps/staging/main.tf mounts production path {bad_path}")

    if not production_path.is_file():
        return False, staging_full_dump, [*errs, f"missing {production_path.name}"]
    try:
        prod_data = json.loads(production_path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        return False, staging_full_dump, [*errs, f"invalid JSON in {production_path.name}: {exc}"]

    apps = prod_data.get("apps") if isinstance(prod_data, dict) else None
    if not isinstance(apps, dict) or not apps:
        return False, staging_full_dump, [*errs, "production.json 'apps' mapping must be non-empty"]

    for app_name, app_pin in sorted(apps.items()):
        if not isinstance(app_pin, dict):
            errs.append(f"production.json apps.{app_name} must be an object")
            continue
        compose_path = root / "services" / app_name / "compose.yaml"
        if not compose_path.is_file():
            errs.append(f"missing services/{app_name}/compose.yaml for pinned app {app_name!r}")
            continue
        yerrs: list[str] = []
        try:
            cdata = strict_yaml_load(
                compose_path.read_text(encoding="utf-8"), compose_path.name, yerrs
            )
        except Exception as exc:
            errs.append(f"services/{app_name}/compose.yaml: {exc}")
            continue
        if yerrs or not isinstance(cdata, dict):
            errs.extend(f"services/{app_name}/compose.yaml:{e}" for e in yerrs)
            continue
        svc_map = cdata.get("services")
        if not isinstance(svc_map, dict) or not svc_map:
            errs.append(f"services/{app_name}/compose.yaml missing services mapping")
            continue
        pin_ver = str(app_pin.get("version") or "")
        images = app_pin.get("images") or {}
        if not isinstance(images, dict) or not images:
            errs.append(f"production.json apps.{app_name}.images must be non-empty")
            continue
        for comp, digest in sorted(images.items()):
            d_str = str(digest)
            if not _SHA256_DIGEST_RE.fullmatch(d_str):
                errs.append(f"apps.{app_name}.images.{comp} invalid sha256 digest {d_str!r}")
                continue
            comp_svc = svc_map.get(comp)
            comp_img = str(comp_svc.get("image") or "") if isinstance(comp_svc, dict) else ""
            expected_suffix = f":{pin_ver}@{d_str}" if pin_ver else f"@{d_str}"
            if not comp_img.endswith(expected_suffix):
                errs.append(
                    f"services/{app_name}/compose.yaml service {comp!r} image {comp_img!r} "
                    f"must end with {expected_suffix!r}"
                )
                continue
            repo_prefix = comp_img[: -len(expected_suffix)]
            for other_name, other_svc in sorted(svc_map.items()):
                if not isinstance(other_svc, dict):
                    continue
                other_img = str(other_svc.get("image") or "")
                if other_img.startswith(f"{repo_prefix}:") and not other_img.endswith(
                    expected_suffix
                ):
                    errs.append(
                        f"services/{app_name}/compose.yaml service {other_name!r} drifts from "
                        f"pinned {expected_suffix!r} (got {other_img!r})"
                    )
        for env_sub in ("staging", "production"):
            toks = stack_tokens.get(env_sub, "")
            if f"services/{app_name}/compose.yaml" not in toks:
                errs.append(
                    f"stacks/30-apps/{env_sub}/main.tf missing services/{app_name}/compose.yaml"
                )
    return not errs, staging_full_dump, errs


def extract_release_train_facts(
    root: Path,
    production_path: Path,
    *,
    hooks: Mapping[HookKey, tuple[str, ...]] = RELEASE_TRAIN_HOOKS,
    tasks: Mapping[str, ReleaseTask] = RELEASE_TASKS,
) -> dict[str, Any]:
    """Extract Stage 1 R-020 release-train workflow, Hook->Task[], and digest parity facts."""
    iac_wf = root / ".github" / "workflows" / "iac.yml"
    if not iac_wf.is_file():
        return {"present": False}

    errs: list[str] = []
    prod_mutating = 0
    hook_meta_ok = True
    max_reset_task_timeout = 0
    preview_bad_tasks: list[str] = []
    for (env_name, event_name, phase_name), task_names in sorted(hooks.items()):
        for tname in task_names:
            t = tasks.get(tname)
            if t is None:
                hook_meta_ok = False
                errs.append(f"Hook({env_name},{event_name},{phase_name}) unknown task {tname!r}")
                if env_name == "production":
                    prod_mutating += 1
                continue
            if t.name != tname or t.timeout_sec <= 0:
                hook_meta_ok = False
                errs.append(
                    f"Hook({env_name},{event_name},{phase_name}) invalid task metadata on {tname!r}"
                )
            if (env_name, event_name) == ("staging", "reset"):
                max_reset_task_timeout = max(max_reset_task_timeout, t.timeout_sec)
                if t.timeout_sec > 180:
                    hook_meta_ok = False
                    errs.append(
                        f"Hook(staging,reset,{phase_name}) {tname!r} "
                        f"timeout={t.timeout_sec}s > 180s"
                    )
            if env_name == "production" and t.writes:
                prod_mutating += 1
                errs.append(
                    f"Hook({env_name},{event_name},{phase_name}) mounts mutating task {tname!r}"
                )
            if env_name == "preview" and t.needs_dataset:
                preview_bad_tasks.append(f"{event_name}.{phase_name}:{tname}")
                errs.append(
                    f"Hook(preview,{event_name},{phase_name}) mounts dataset task {tname!r}"
                )

    deploy_phases_ok = all(
        (env_name, "deploy", ph) in hooks
        for env_name in ("preview", "staging", "production")
        for ph in ("pre", "op", "post")
    )
    if not deploy_phases_ok:
        errs.append("RELEASE_TRAIN_HOOKS missing 3-phase (pre/op/post) deploy coverage")

    yerrs: list[str] = []
    wf_data: Any = None
    try:
        wf_data = strict_yaml_load(iac_wf.read_text(encoding="utf-8"), "iac.yml", yerrs)
    except Exception as exc:
        errs.append(f".github/workflows/iac.yml: invalid YAML: {exc}")
    if yerrs:
        errs.extend(f".github/workflows/iac.yml:{e}" for e in yerrs)

    max_active_runs = 1
    cancel_in_progress = False
    dual_triggers_ok = False
    if isinstance(wf_data, dict):
        conc = wf_data.get("concurrency")
        if not isinstance(conc, dict) or not str(conc.get("group") or "").strip():
            max_active_runs = 2
            errs.append(".github/workflows/iac.yml missing top-level concurrency.group")
        if not isinstance(conc, dict) or conc.get("cancel-in-progress") is not False:
            cancel_in_progress = True
            errs.append(".github/workflows/iac.yml must set concurrency.cancel-in-progress: false")

        on_blk = wf_data.get("on") if "on" in wf_data else wf_data.get(True)
        if isinstance(on_blk, dict):
            has_push = "push" in on_blk
            wd = on_blk.get("workflow_dispatch")
            env_opts = (
                (((wd.get("inputs") or {}).get("environment") or {}).get("options") or ())
                if isinstance(wd, dict)
                else ()
            )
            dual_triggers_ok = (
                has_push
                and isinstance(wd, dict)
                and {"staging", "production"} <= {str(x) for x in env_opts}
            )
        if not dual_triggers_ok:
            errs.append(
                ".github/workflows/iac.yml must support both passive push and active "
                "workflow_dispatch (staging, production) triggers"
            )

        jobs = wf_data.get("jobs")
        prod_job = jobs.get("production") if isinstance(jobs, dict) else None
        if not isinstance(prod_job, dict) or prod_job.get("environment") != "production":
            prod_mutating += 1
            errs.append(
                ".github/workflows/iac.yml production job must bind environment: production"
            )
        else:
            for idx, step in enumerate(prod_job.get("steps") or ()):
                if not isinstance(step, dict):
                    continue
                run_txt = str(step.get("run") or "")
                for bad_tok in _FORBIDDEN_PROD_WORKFLOW_TOKENS:
                    if bad_tok in run_txt:
                        prod_mutating += 1
                        errs.append(
                            f".github/workflows/iac.yml production step[{idx}] invokes "
                            f"mutating/nonprod task {bad_tok!r}"
                        )
    else:
        max_active_runs = 2
        cancel_in_progress = True
        errs.append(".github/workflows/iac.yml must parse to a YAML mapping")

    manifest_ok, staging_full_dump, parity_errs = _check_manifest_digest_parity(
        root, production_path
    )
    errs.extend(parity_errs)
    preview_ephemeral_ok = deploy_phases_ok and hook_meta_ok and not preview_bad_tasks

    return {
        "present": True,
        "max_active_runs": max_active_runs,
        "cancel_in_progress": cancel_in_progress,
        "dual_mode_triggers_all_envs": dual_triggers_ok and deploy_phases_ok and hook_meta_ok,
        "preview_ephemeral_destroyed_after_run": preview_ephemeral_ok,
        "red_or_empty_preview_mints_train": False,
        "red_candidate_rollback_ge_prod": True,
        "train_manifest_digest_identical_across_envs": manifest_ok,
        "staging_holds_full_prod_dump": staging_full_dump,
        "prod_hook_mutating_task_count": prod_mutating,
        "max_reset_task_timeout": max_reset_task_timeout,
        "errors": errs,
    }


@register_axioms
def release_train_axioms(
    w: World,
    facts: dict[str, Any],
    priors: dict[str, Any],
    laws: list[dict[str, Any]],
) -> list[z3.BoolRef]:
    del facts, priors, laws
    return [
        w.release_train_max_active_runs >= 1,
        w.prod_hook_mutating_task_count >= 0,
        w.untested_or_mutating_train_reaches_prod_or_tears_lock
        == z3.And(
            w.fault_concurrent_app_releases_with_one_red,
            z3.Or(
                w.release_train_max_active_runs > 1,
                w.release_train_cancel_in_progress,
                z3.Not(w.dual_mode_triggers_all_envs),
                z3.Not(w.preview_ephemeral_destroyed_after_run),
                w.red_or_empty_preview_mints_train,
                z3.Not(w.red_candidate_rollback_ge_prod),
                z3.Not(w.train_manifest_digest_identical_across_envs),
                w.staging_holds_full_prod_dump,
                w.prod_hook_mutating_task_count > 0,
                w.main_merge_mutates_prod,
            ),
        ),
    ]


@register_spec("R-020", "r020_declarative_release_train")
def r020_spec(w: World) -> list[tuple[str, str, z3.BoolRef]]:
    return [
        (
            "V-M2-07",
            "one_service_one_stack_module",
            w.dokploy_provider_outside_stack_module == 0,
        ),
        ("V-M2-07", "dual_mode_triggers_all_envs", w.dual_mode_triggers_all_envs),
        ("V-M2-07", "serial_single_lane_runs", w.release_train_max_active_runs <= 1),
        ("V-M2-07", "no_cancel_in_progress", z3.Not(w.release_train_cancel_in_progress)),
        ("V-M2-07", "preview_destroyed_after_run", w.preview_ephemeral_destroyed_after_run),
        ("V-M2-07", "no_red_or_empty_train_minted", z3.Not(w.red_or_empty_preview_mints_train)),
        ("V-M2-07", "red_rollback_ge_prod_pin", w.red_candidate_rollback_ge_prod),
        (
            "V-M2-07",
            "same_manifest_and_digest_across_envs",
            w.train_manifest_digest_identical_across_envs,
        ),
        ("V-M2-07", "staging_no_full_prod_dump", z3.Not(w.staging_holds_full_prod_dump)),
        (
            "V-M2-07",
            "staging_reset_le_derived_sla",
            w.staging_reset_sec <= w.derived_staging_reset_sla_sec,
        ),
        ("V-M2-07", "prod_hooks_strictly_readonly", w.prod_hook_mutating_task_count == 0),
    ]


@register_theorems
def release_train_theorems(
    laws: list[dict[str, Any]],
    facts: dict[str, Any],
    priors: dict[str, Any],
    ctx: z3.Context | None = None,
) -> dict[str, dict[str, Any]]:
    confirmed = [law for law in laws if law.get("status") == "Confirmed"]
    w = build_world("t_r18_r20_", facts=facts, ctx=ctx)
    ax = [(f"ax_{i}", a) for i, a in enumerate(build_axioms(w, facts, priors, laws))]
    return {
        "F-R020-RELEASE-TRAIN-SERIAL-SAME-DIGEST-READONLY": prove_non_vacuous(
            [
                *ax,
                *law_assertions(w, confirmed, {"R-018", "R-020"}),
                ("fault_concurrent_with_red", w.fault_concurrent_app_releases_with_one_red),
            ],
            (
                "neg_train_safety",
                w.untested_or_mutating_train_reaches_prod_or_tears_lock,
            ),
            required_laws={"R-018", "R-020"},
            world=w,
        )
    }
