"""Stage 1 R-011 extractor checking production Dokploy Access denial and staging refusal probe."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from formal.engine.paths import REPO_ROOT
from formal.model.parsers import load_hcl_file, strict_yaml_load

__all__ = ["extract_prod_dokploy_refusal_errors"]


def _extract_foundation_access_apps(root: Path) -> tuple[dict[str, dict[str, Any]], list[str]]:
    """Parse `locals.access_apps` from `stacks/00-foundation/*.tf`."""
    fdir = root / "stacks" / "00-foundation"
    if not fdir.is_dir():
        return {}, []
    errs: list[str] = []
    apps: dict[str, dict[str, Any]] = {}
    for tf in sorted(fdir.glob("*.tf")):
        try:
            ast = load_hcl_file(tf)
        except ValueError as exc:
            errs.append(f"stacks/00-foundation/{tf.name}:{exc}")
            continue
        for block in ast.get("locals") or []:
            if not isinstance(block, dict):
                continue
            raw_apps = block.get("access_apps")
            if not isinstance(raw_apps, dict):
                continue
            for app_key, spec in raw_apps.items():
                if isinstance(spec, dict):
                    apps[str(app_key)] = spec
    return apps, errs


def _is_access_refusal_probe(run_script: str) -> bool:
    """Pre-#289 probe: CF Access service token rejected by prod Dokploy web and TCP hosts."""
    has_creds = "CF-Access-Client-Id" in run_script and "CF-Access-Client-Secret" in run_script
    has_web = "dokploy.${domain}" in run_script or "dokploy." in run_script
    has_tcp = "dokploy-tcp.${domain}" in run_script or "dokploy-tcp." in run_script
    has_reject = any(code in run_script for code in ("302", "403")) and "exit 1" in run_script
    return has_creds and has_web and has_tcp and has_reject


def _is_key_scope_refusal_probe(run_script: str) -> bool:
    """Post-#289 probe: scoped staging/preview Dokploy API key rejected on production target."""
    low = run_script.lower()
    has_key = "x-api-key" in low or "dokploy_api_key" in low or "authorization:" in low
    has_prod_host = (
        "dokploy.${domain}" in run_script
        or "dokploy-tcp.${domain}" in run_script
        or "dokploy00" in run_script
    )
    has_prod_scope = "production" in low or "prod" in low
    has_reject = any(code in run_script for code in ("401", "403")) and (
        "exit 1" in run_script or "exit 2" in run_script
    )
    return has_key and has_prod_host and has_prod_scope and has_reject


def _has_active_refusal_probe(steps: Any) -> bool:
    if not isinstance(steps, list):
        return False
    for step in steps:
        if not isinstance(step, dict):
            continue
        cond = step.get("if")
        if cond is False or (isinstance(cond, str) and cond.strip().lower() == "false"):
            continue
        run_script = step.get("run")
        if not isinstance(run_script, str):
            continue
        if _is_access_refusal_probe(run_script) or _is_key_scope_refusal_probe(run_script):
            return True
    return False


def extract_prod_dokploy_refusal_errors(root: Path) -> list[str]:
    """Return R-011 violations for prod Dokploy Access admission or missing refusal probe."""
    errs: list[str] = []

    fdir = root / "stacks" / "00-foundation"
    if fdir.is_dir() or root == REPO_ROOT:
        access_apps, parse_errs = _extract_foundation_access_apps(root)
        errs.extend(parse_errs)
        if not parse_errs:
            prod_apps = {
                k: v
                for k, v in access_apps.items()
                if "dokploy" in k.lower() and "staging" not in k.lower()
            }
            if not prod_apps:
                errs.append("stacks/00-foundation/locals.tf:access_apps:missing_dokploy_prod")
            else:
                for key, spec in sorted(prod_apps.items()):
                    # Dedicated prod app (`dokploy_prod` / `*prod*`) must never admit staging token.
                    if "prod" in key.lower() and spec.get("allow_ci_staging") is not False:
                        errs.append(
                            f"stacks/00-foundation/locals.tf:access_apps.{key}"
                            ":allow_ci_staging_not_false"
                        )

    wf_path = root / ".github" / "workflows" / "iac.yml"
    if wf_path.is_file() or root == REPO_ROOT:
        if not wf_path.is_file():
            errs.append(".github/workflows/iac.yml:missing")
        else:
            yerrs: list[str] = []
            doc = strict_yaml_load(wf_path.read_text(encoding="utf-8"), "iac.yml", yerrs)
            if yerrs or not isinstance(doc, dict):
                errs.extend(f".github/workflows/iac.yml:{e}" for e in (yerrs or ["invalid_yaml"]))
            else:
                jobs = doc.get("jobs")
                staging_job = jobs.get("staging") if isinstance(jobs, dict) else None
                steps = staging_job.get("steps") if isinstance(staging_job, dict) else None
                if not _has_active_refusal_probe(steps):
                    errs.append(
                        ".github/workflows/iac.yml:jobs.staging:missing_prod_dokploy_refusal_probe"
                    )

    return errs
