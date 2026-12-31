"""Stage 1 release-train Hook(env, event, phase) -> Task[] contract and IR extractor."""

from __future__ import annotations

import json
import re
import subprocess
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal

from formal.engine.priors import parse_strict_semver
from formal.model.extractors.env_hcl import Evaluator, Obj, top_blocks
from formal.model.parsers import hcl_unquote, load_hcl_file, strict_yaml_load, walk_hcl_tokens

TrainEnv = Literal["preview", "staging", "production"]
TrainEvent = Literal["deploy", "benchmark", "audit", "reset"]
TrainPhase = Literal["pre", "op", "post"]
HookKey = tuple[TrainEnv, TrainEvent, TrainPhase]

_ANY_RESET_SLA_MENTION_RE = re.compile(r"\bRESET_SLA_SECONDS\s*=")
_STRICT_RESET_SLA_LINE_RE = re.compile(
    r"^\s*(?:export\s+)?RESET_SLA_SECONDS\s*=\s*[\"']?(-?\d+)[\"']?\s*(?:#.*)?$"
)
_SHA256_DIGEST_RE = re.compile(r"sha256:[0-9a-f]{64}")
_COMPOSE_TAG_DIGEST_RE = re.compile(
    r"^(?P<repo>.+):(?P<ver>v\d+\.\d+\.\d+)@(?P<digest>sha256:[0-9a-f]{64})\Z"
)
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
        "stack_converge", "MOD-04", writes=True, needs_dataset=False, timeout_sec=600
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
        "staging_seed_reset", "MOD-04", writes=True, needs_dataset=False, timeout_sec=300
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
    """Extract sole positive integer RESET_SLA_SECONDS literal from scripts/staging_reset.sh."""
    script = root / "scripts" / "staging_reset.sh"
    if not script.is_file():
        return None, None
    found: list[int] = []
    for lineno, raw in enumerate(script.read_text(encoding="utf-8").splitlines(), start=1):
        if raw.lstrip().startswith("#"):
            continue
        if not _ANY_RESET_SLA_MENTION_RE.search(raw):
            continue
        m = _STRICT_RESET_SLA_LINE_RE.match(raw)
        if m is None:
            return (
                None,
                f"scripts/staging_reset.sh:{lineno}: non-literal RESET_SLA_SECONDS assignment",
            )
        found.append(int(m.group(1)))
    if len(found) != 1 or found[0] <= 0:
        return (
            None,
            f"scripts/staging_reset.sh must define one positive RESET_SLA_SECONDS (got {found})",
        )
    return found[0], None


def _load_pinned_iac_compose_text(
    root: Path, production_path: Path, iac_sha: str, app_name: str
) -> str | None:
    """Return services/<app>/compose.yaml at production.json .iac when git history is available."""
    if (
        production_path == root / "production.json"
        and (root / ".git").exists()
        and re.fullmatch(r"[0-9a-f]{40}", iac_sha)
    ):
        has_commit = subprocess.run(
            ["git", "-C", str(root), "cat-file", "-e", f"{iac_sha}^{{commit}}"],
            capture_output=True,
            text=True,
            check=False,
        )
        if has_commit.returncode == 0:
            proc = subprocess.run(
                ["git", "-C", str(root), "show", f"{iac_sha}:services/{app_name}/compose.yaml"],
                capture_output=True,
                text=True,
                check=False,
            )
            return proc.stdout if proc.returncode == 0 else None
    compose_path = root / "services" / app_name / "compose.yaml"
    return compose_path.read_text(encoding="utf-8") if compose_path.is_file() else None


def _extract_staging_var_defaults(root: Path) -> tuple[dict[str, str], list[str]]:
    """Extract default string literals from stacks/30-apps/staging/variables.tf."""
    var_tf = root / "stacks" / "30-apps" / "staging" / "variables.tf"
    if not var_tf.is_file():
        return {}, []
    try:
        ast = load_hcl_file(var_tf)
    except ValueError as exc:
        return {}, [f"stacks/30-apps/staging/variables.tf:{exc}"]
    defaults: dict[str, str] = {}
    for blk in ast.get("variable") or ():
        if not isinstance(blk, dict):
            continue
        for raw_name, body in blk.items():
            if raw_name.startswith("__") or not isinstance(body, dict):
                continue
            if "default" in body and isinstance(body["default"], str):
                defaults[str(hcl_unquote(raw_name))] = str(hcl_unquote(body["default"]))
    return defaults, []


def _verify_compose_service_image(
    svc_map: dict[str, Any],
    label: str,
    comp: str,
    expected_ver: str | None,
    expected_digest: str | None,
    errs: list[str],
) -> tuple[str | None, str | None]:
    """Verify service `comp` and sibling repo services share one immutable :vX.Y.Z@sha256 pin."""
    comp_svc = svc_map.get(comp)
    comp_img = str(comp_svc.get("image") or "") if isinstance(comp_svc, dict) else ""
    m = _COMPOSE_TAG_DIGEST_RE.match(comp_img)
    if m is None:
        errs.append(f"{label} service {comp!r} image {comp_img!r} must pin :vX.Y.Z@sha256:<64-hex>")
        return None, None
    repo_prefix, ver, digest = m.group("repo"), m.group("ver"), m.group("digest")
    if expected_ver and ver != expected_ver:
        errs.append(f"{label} service {comp!r} version {ver!r} != expected {expected_ver!r}")
    if expected_digest and digest != expected_digest:
        errs.append(f"{label} service {comp!r} digest {digest} != expected {expected_digest}")
    expected_suffix = f":{ver}@{digest}"
    for other_name, other_svc in sorted(svc_map.items()):
        if not isinstance(other_svc, dict):
            continue
        other_img = str(other_svc.get("image") or "")
        if other_img.startswith(f"{repo_prefix}:") and not other_img.endswith(expected_suffix):
            errs.append(
                f"{label} service {other_name!r} drifts from {expected_suffix!r} "
                f"(got {other_img!r})"
            )
    return ver, digest


def _eval_app_compose_files(
    root: Path, tf_path: Path, env_sub: str, names_doc: dict[str, Any] | None
) -> dict[str, str] | None:
    """Evaluate `local.app_compose_files` in a 30-apps stack when `names.json` is available."""
    if names_doc is None:
        return None
    import hcl2

    try:
        tree = hcl2.parses(tf_path.read_text(encoding="utf-8"))
    except Exception:
        return None
    blocks = top_blocks(tree)
    locals_: dict[str, Any] = {}
    for kind, attrs in blocks:
        if kind == "locals":
            locals_.update(attrs)
    if "app_compose_files" not in locals_:
        return None
    ev = Evaluator(f"stacks/30-apps/{env_sub}", locals_, {"names.json": names_doc}, root=root)
    val = ev.eval(locals_["app_compose_files"])
    if not isinstance(val, Obj):
        return None
    out: dict[str, str] = {}
    for key, thunk in val.items():
        resolved = thunk()
        if isinstance(resolved, str):
            out[key] = resolved
    return out


def _check_manifest_digest_parity(
    root: Path, production_path: Path
) -> tuple[bool, bool, bool, list[str]]:
    """Verify .iac prod pin parity, HEAD staging<->compose parity, and candidate >= prod_pin."""
    errs: list[str] = []
    staging_full_dump = False
    rollback_ge_prod = True
    stack_tokens: dict[str, str] = {}
    resolved_compose_maps: dict[str, dict[str, str] | None] = {}
    names_path = root / "names.json"
    names_doc: dict[str, Any] | None = None
    if names_path.is_file():
        try:
            loaded = json.loads(names_path.read_text(encoding="utf-8"))
            if isinstance(loaded, dict):
                names_doc = loaded
        except json.JSONDecodeError:
            names_doc = None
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
        resolved_compose_maps[env_sub] = _eval_app_compose_files(root, tf_path, env_sub, names_doc)
        if "../../../modules/stack" not in tokens:
            errs.append(f"stacks/30-apps/{env_sub}/main.tf must invoke ../../../modules/stack")
        if env_sub == "staging":
            for bad_path in _FORBIDDEN_STAGING_PROD_DATA_PATHS:
                if bad_path in tokens:
                    staging_full_dump = True
                    errs.append(f"stacks/30-apps/staging/main.tf mounts production path {bad_path}")

    staging_defaults, var_errs = _extract_staging_var_defaults(root)
    errs.extend(var_errs)

    if not production_path.is_file():
        return (
            False,
            staging_full_dump,
            rollback_ge_prod,
            [*errs, f"missing {production_path.name}"],
        )
    try:
        prod_data = json.loads(production_path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        return (
            False,
            staging_full_dump,
            rollback_ge_prod,
            [*errs, f"invalid JSON in {production_path.name}: {exc}"],
        )

    apps = prod_data.get("apps") if isinstance(prod_data, dict) else None
    iac_sha = str(prod_data.get("iac") or "") if isinstance(prod_data, dict) else ""
    if not isinstance(apps, dict) or not apps:
        return (
            False,
            staging_full_dump,
            rollback_ge_prod,
            [*errs, "production.json 'apps' mapping must be non-empty"],
        )

    for app_name, app_pin in sorted(apps.items()):
        if not isinstance(app_pin, dict):
            errs.append(f"production.json apps.{app_name} must be an object")
            continue
        pin_ver = str(app_pin.get("version") or "")
        images = app_pin.get("images") or {}
        if not isinstance(images, dict) or not images:
            errs.append(f"production.json apps.{app_name}.images must be non-empty")
            continue

        # 1. Production pin parity against services/<app>/compose.yaml at pinned .iac commit.
        iac_compose_txt = _load_pinned_iac_compose_text(root, production_path, iac_sha, app_name)
        if iac_compose_txt is None:
            errs.append(f"missing services/{app_name}/compose.yaml for pinned app {app_name!r}")
            continue
        yerrs: list[str] = []
        try:
            iac_cdata = strict_yaml_load(iac_compose_txt, f"{app_name}/compose.yaml@iac", yerrs)
        except Exception as exc:
            errs.append(f"services/{app_name}/compose.yaml@iac: {exc}")
            continue
        if (
            yerrs
            or not isinstance(iac_cdata, dict)
            or not isinstance(iac_cdata.get("services"), dict)
        ):
            errs.extend(
                f"services/{app_name}/compose.yaml@iac:{e}" for e in (yerrs or ["no services"])
            )
            continue

        # 2. Working-tree HEAD compose <-> stacks/30-apps/staging/variables.tf parity.
        head_compose_path = root / "services" / app_name / "compose.yaml"
        if not head_compose_path.is_file():
            errs.append(f"missing working-tree services/{app_name}/compose.yaml")
            continue
        hyerrs: list[str] = []
        try:
            head_cdata = strict_yaml_load(
                head_compose_path.read_text(encoding="utf-8"), head_compose_path.name, hyerrs
            )
        except Exception as exc:
            errs.append(f"services/{app_name}/compose.yaml: {exc}")
            continue
        if (
            hyerrs
            or not isinstance(head_cdata, dict)
            or not isinstance(head_cdata.get("services"), dict)
        ):
            errs.extend(
                f"services/{app_name}/compose.yaml:{e}" for e in (hyerrs or ["no services"])
            )
            continue

        for comp, digest in sorted(images.items()):
            d_str = str(digest)
            if not _SHA256_DIGEST_RE.fullmatch(d_str):
                errs.append(f"apps.{app_name}.images.{comp} invalid sha256 digest {d_str!r}")
                continue
            _verify_compose_service_image(
                iac_cdata["services"],
                f"services/{app_name}/compose.yaml@iac",
                comp,
                pin_ver,
                d_str,
                errs,
            )
            stg_ver = staging_defaults.get(f"{app_name}_version")
            stg_dig = staging_defaults.get(f"{app_name}_image_digest")
            head_ver, _head_dig = _verify_compose_service_image(
                head_cdata["services"],
                f"services/{app_name}/compose.yaml",
                comp,
                stg_ver,
                stg_dig,
                errs,
            )
            prod_sv = parse_strict_semver(pin_ver)
            head_sv = parse_strict_semver(head_ver) if head_ver else None
            if prod_sv is not None and head_sv is not None and head_sv < prod_sv:
                rollback_ge_prod = False
                errs.append(
                    f"services/{app_name}/compose.yaml candidate {head_ver} < prod pin {pin_ver}"
                )

        for env_sub in ("staging", "production"):
            expected_path = f"services/{app_name}/compose.yaml"
            resolved_map = resolved_compose_maps.get(env_sub)
            if resolved_map is not None:
                if resolved_map.get(app_name) != expected_path:
                    errs.append(f"stacks/30-apps/{env_sub}/main.tf missing {expected_path}")
            else:
                toks = stack_tokens.get(env_sub, "")
                if expected_path not in toks:
                    errs.append(f"stacks/30-apps/{env_sub}/main.tf missing {expected_path}")
    return not errs, staging_full_dump, rollback_ge_prod, errs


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
    seen_prod_converge = False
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
                if t.timeout_sec > 300:
                    hook_meta_ok = False
                    errs.append(
                        f"Hook(staging,reset,{phase_name}) {tname!r} "
                        f"timeout={t.timeout_sec}s > 300s"
                    )
            if env_name == "production" and t.writes:
                if (
                    (event_name, phase_name) == ("deploy", "op")
                    and tname == "stack_converge"
                    and not seen_prod_converge
                ):
                    seen_prod_converge = True
                else:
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
        bool(hooks.get((env_name, "deploy", ph)))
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
    preview_workflow_present = False
    if isinstance(wf_data, dict):
        conc = wf_data.get("concurrency")
        top_grp = str(conc.get("group") or "").strip() if isinstance(conc, dict) else ""
        if not top_grp:
            max_active_runs = 2
            errs.append(".github/workflows/iac.yml missing top-level concurrency.group")
        elif "github.run_id" not in top_grp:
            max_active_runs = 2
            errs.append(
                ".github/workflows/iac.yml top-level concurrency.group must isolate non-PR runs "
                "with github.run_id so later pushes cannot cancel a queued production release"
            )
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
            env_opt_set = {str(x) for x in env_opts}
            dual_triggers_ok = (
                has_push
                and isinstance(wd, dict)
                and {"staging", "production"} <= env_opt_set
            )
            jobs_blk = wf_data.get("jobs") if isinstance(wf_data.get("jobs"), dict) else {}
            prev_job = jobs_blk.get("preview")
            preview_workflow_present = (
                has_push
                and isinstance(wd, dict)
                and {"preview", "staging", "production"} <= env_opt_set
                and isinstance(prev_job, dict)
                and prev_job.get("environment") == "preview"
            )
        if not dual_triggers_ok:
            errs.append(
                ".github/workflows/iac.yml must support both passive push and active "
                "workflow_dispatch (staging, production) triggers"
            )

        jobs = wf_data.get("jobs")
        if isinstance(jobs, dict):
            for jname, jcfg in sorted(jobs.items()):
                if not isinstance(jcfg, dict) or "concurrency" not in jcfg:
                    continue
                jconc = jcfg.get("concurrency")
                if not isinstance(jconc, dict) or not str(jconc.get("group") or "").strip():
                    max_active_runs = 2
                    errs.append(
                        f".github/workflows/iac.yml job {jname!r} invalid concurrency.group"
                    )
                if not isinstance(jconc, dict) or jconc.get("cancel-in-progress") is not False:
                    cancel_in_progress = True
                    errs.append(
                        f".github/workflows/iac.yml job {jname!r} must not override "
                        "cancel-in-progress: false"
                    )
        prod_job = jobs.get("production") if isinstance(jobs, dict) else None
        if isinstance(prod_job, dict):
            pconc = prod_job.get("concurrency")
            pgrp = str(pconc.get("group") or "").strip() if isinstance(pconc, dict) else ""
            if not pgrp or "inputs.action" not in pgrp or "github.run_id" not in pgrp:
                max_active_runs = 2
                errs.append(
                    ".github/workflows/iac.yml production job must define concurrency.group "
                    "isolating apply from plan-summary via inputs.action and github.run_id"
                )
            elif pconc.get("cancel-in-progress") is not False:
                cancel_in_progress = True
                errs.append(
                    ".github/workflows/iac.yml production job must set "
                    "concurrency.cancel-in-progress: false"
                )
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

    manifest_ok, staging_full_dump, rollback_ge_prod, parity_errs = _check_manifest_digest_parity(
        root, production_path
    )
    errs.extend(parity_errs)
    preview_ephemeral_ok = deploy_phases_ok and hook_meta_ok and not preview_bad_tasks

    def _job_has_always_teardown(job_cfg: Any) -> bool:
        if not isinstance(job_cfg, dict):
            return False
        if job_cfg.get("runs-on") != "ubuntu-latest":
            return False
        tmo = job_cfg.get("timeout-minutes")
        if not isinstance(tmo, int) or isinstance(tmo, bool) or not (0 < tmo <= 120):
            return False
        for step in job_cfg.get("steps") or ():
            if (
                isinstance(step, dict)
                and "always()" in str(step.get("if") or "")
                and "preview-teardown" in str(step.get("run") or "")
            ):
                return True
        return False

    jobs_map = wf_data.get("jobs") if isinstance(wf_data, dict) else {}
    run_sh_path = root / ".github" / "actions" / "iac" / "run_iac_stack.sh"
    run_sh_txt = run_sh_path.read_text(encoding="utf-8") if run_sh_path.is_file() else ""
    preview_teardown_wired = (
        isinstance(jobs_map, dict)
        and _job_has_always_teardown(jobs_map.get("validate"))
        and _job_has_always_teardown(jobs_map.get("preview"))
        and "preview_teardown()" in run_sh_txt
        and "docker rm -fv" in run_sh_txt
        and '"down", "-v", "--remove-orphans"' in run_sh_txt
    )
    # The `train` job mints. It must follow a green preview (no status function lets it run after a
    # red one), and its script must refuse a manifest that the last issued train already carries.
    train_job = jobs_map.get("train") if isinstance(jobs_map, dict) else None
    train_job = train_job if isinstance(train_job, dict) else {}
    train_needs = train_job.get("needs") or []
    train_needs = [train_needs] if isinstance(train_needs, str) else train_needs
    train_if = str(train_job.get("if") or "")
    train_py_path = root / ".github" / "actions" / "iac" / "train.py"
    train_py_txt = train_py_path.read_text(encoding="utf-8") if train_py_path.is_file() else ""
    no_red_empty_mint = (
        "PREVIEW_ALL_APPS_RED_NO_TAG" in run_sh_txt
        and "preview" in train_needs
        and not any(fn in train_if for fn in ("always(", "failure(", "cancelled("))
        and "TRAIN_NO_DIFF" in train_py_txt
    )
    prev_job_cfg = jobs_map.get("preview") if isinstance(jobs_map, dict) else None
    prev_perms = prev_job_cfg.get("permissions") if isinstance(prev_job_cfg, dict) else {}
    prev_writes_tags = isinstance(prev_perms, dict) and prev_perms.get("contents") == "write"
    red_or_empty_mints_train = (not no_red_empty_mint) or prev_writes_tags

    return {
        "present": True,
        "max_active_runs": max_active_runs,
        "cancel_in_progress": cancel_in_progress,
        "dual_mode_triggers_all_envs": dual_triggers_ok and deploy_phases_ok and hook_meta_ok,
        "preview_workflow_present": preview_workflow_present,
        "preview_ephemeral_destroyed_after_run": preview_ephemeral_ok,
        "preview_teardown_wired": preview_teardown_wired,
        "red_or_empty_preview_mints_train": red_or_empty_mints_train,
        "red_candidate_rollback_ge_prod": rollback_ge_prod,
        "train_manifest_digest_identical_across_envs": manifest_ok,
        "staging_holds_full_prod_dump": staging_full_dump,
        "prod_hook_mutating_task_count": prod_mutating,
        "max_reset_task_timeout": max_reset_task_timeout,
        "errors": errs,
    }

