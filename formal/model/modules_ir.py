"""Stage 1 six-facet extractor over formal/pinned/modules.yaml, stacks, composes and workflows."""

from __future__ import annotations

import re
import subprocess
from pathlib import Path
from typing import Any

import yaml

from formal.engine.modules import load_modules, resolve_path_owner
from formal.engine.paths import REPO_ROOT
from formal.engine.registry import RepoIR
from formal.model.extractors.env_graph import extract_env_graph
from formal.model.extractors.env_workflow import local_workflow
from formal.model.parsers import (
    extract_hcl_providers,
    load_hcl_file,
    strict_yaml_load,
    walk_hcl_tokens,
)
from lib.ssot import (
    get_internal_domain,
    load_yaml_text,
    prod_s3_endpoint,
    shared_endpoint,
)

__all__ = ["extract_facet_prose_drift", "extract_module_contracts"]

_RETIRED_FACET_TERMS = (
    "storage halt guard",
    "bot_os_guardian",
    "crawler-halt",
)
_FACET_RAM_RE = re.compile(
    r"(?:(?P<span_ram>\d+\.\.\d+)\s*Gi?B\b|(?P<single_ram>\d+)\s*Gi?B\b)"
    r"(?!\s*(?:swap|disk|xfs|ssd|nvme|volume)\b)",
    re.IGNORECASE,
)
_UNBUILT_MECHANISM_TOKENS = (
    'storage "raft"',
    "token_type",
    "exit-after-auth",
    "expire-97d",
    "/sla-export",
)
_ISSUE_REF_RE = re.compile(r"#\d+")
_OPERATIONAL_CODE_DIRS = ("hosts", "stacks", "scripts", "services")

_PARTITION_ROOTS = (
    "stacks",
    "modules",
    "services",
    "hosts",
    "scripts",
    ".github",
    ".agents",
    ".claude",
    "formal",
    "lib",
)
_PARTITION_FILES = (
    "AGENTS.md",
    "CLAUDE.md",
    "RUNBOOK.md",
    "facts.yaml",
    "names.json",
    "production.json",
    "pyproject.toml",
)
_TIER_TO_UNIT = {
    "prod_app": "MOD-06.prod",
    "shared_data": "MOD-05.store",
    "nonprod_app": "MOD-06.nonprod",
    "bot_sandbox": "MOD-07",
    "net_gateway": "MOD-03",
    "deploy_ctrl": "MOD-04.ctrl",
    "external_vps": "MOD-06.vps",
}
_BASELINE_APP_SECRET_NAMES = frozenset({"canary", "rustfs", "portal"})
_OBSERVER_CONTAINERS = frozenset(
    {"signoz", "otel-collector", "op-dashboard", "op-api", "op-worker", "homer"}
)
_SECRET_REF_RE = re.compile(r"\bsecrets\.([A-Z][A-Z0-9_]*)\b")
_STACK_UNITS = (
    ("stacks/00-foundation", "MOD-03"),
    ("stacks/10-base/nodes", "MOD-04.ctrl"),
    ("stacks/10-base", "MOD-04.edge"),
    ("stacks/15-secrets/prod", "MOD-04.ctrl"),
    ("stacks/20-platform", "MOD-04.ctrl"),
    ("stacks/30-apps/production", "MOD-04.ctrl"),
    ("stacks/30-apps/staging", "MOD-04.ctrl"),
)


def _iter_operational_files(root: Path) -> list[str]:
    """Return sorted repo-relative POSIX paths under operational directories and root files."""
    if (root / ".git").exists():
        proc = subprocess.run(
            ["git", "-C", str(root), "ls-files"],
            capture_output=True,
            text=True,
            check=False,
        )
        if proc.returncode == 0:
            tracked = proc.stdout.splitlines()
            return sorted(
                p
                for p in tracked
                if p in _PARTITION_FILES
                or any(p.startswith(f"{r}/") for r in _PARTITION_ROOTS)
            )
    found: list[str] = []
    for rel in _PARTITION_FILES:
        if (root / rel).is_file():
            found.append(rel)
    for sub in _PARTITION_ROOTS:
        base = root / sub
        if not base.is_dir():
            continue
        for p in sorted(base.rglob("*")):
            if not p.is_file():
                continue
            parts = p.relative_to(root).parts
            if "__pycache__" in parts or ".terraform" in parts:
                continue
            if p.suffix == ".pyc":
                continue
            found.append(p.relative_to(root).as_posix())
    return sorted(set(found))


def _add_edge(ir: RepoIR, kind: str, src: str, dst: str, reason: str) -> None:
    if src == dst:
        return
    ir.unit_edges_by_kind[kind].setdefault((src, dst), reason)


def _extract_path_partition(root: Path, mods: dict[str, Any]) -> list[str]:
    errs: list[str] = []
    for rel in _iter_operational_files(root):
        owner, winners = resolve_path_owner(rel, mods)
        if owner is None:
            if not winners:
                errs.append(f"unowned:{rel}")
            else:
                errs.append(f"ambiguous:{rel}:{winners}")
    return errs


def _extract_stack_edges_and_encap(
    ir: RepoIR, root: Path, facts: dict[str, Any], *, r028_confirmed: bool
) -> list[str]:
    encap_errs: list[str] = []
    internal_dom = get_internal_domain(facts)
    vps_hosts = {
        n
        for n, m in (facts.get("machines") or {}).items()
        if isinstance(m, dict) and m.get("external")
    }
    for stack_rel, src_unit in _STACK_UNITS:
        sdir = root / stack_rel
        if not sdir.is_dir():
            continue
        # Scan direct .tf files only (exclude nested stacks/10-base/nodes when scanning 10-base).
        for tf in sorted(sdir.glob("*.tf")):
            try:
                ast = load_hcl_file(tf)
            except ValueError as exc:
                encap_errs.append(f"{tf.relative_to(root).as_posix()}:{exc}")
                continue
            prov_blocks, req_keys, prov_err = extract_hcl_providers(tf)
            if prov_err:
                encap_errs.append(f"{tf.relative_to(root).as_posix()}:{prov_err}")
                continue
            providers = set(prov_blocks) | set(req_keys)
            tokens = "\n".join(walk_hcl_tokens(ast))
            if "proxmox" in providers:
                if src_unit != "MOD-03":
                    encap_errs.append(f"{stack_rel}/{tf.name}:proxmox_outside_MOD-03")
                _add_edge(ir, "unit_converge_dep", src_unit, "MOD-02", f"{stack_rel}:proxmox")
            if "cloudflare" in providers:
                _add_edge(ir, "unit_converge_dep", src_unit, "MOD-01", f"{stack_rel}:cloudflare")
            if "vault" in providers:
                _add_edge(ir, "unit_converge_dep", src_unit, "MOD-04.ctrl", f"{stack_rel}:vault")
                if src_unit == "MOD-04.edge":
                    encap_errs.append(f"{stack_rel}/{tf.name}:edge_uses_vault_provider")
            if "dokploy" in providers:
                encap_errs.append(f"{stack_rel}/{tf.name}:dokploy_provider_outside_modules_stack")
                _add_edge(ir, "unit_converge_dep", src_unit, "MOD-04.ctrl", f"{stack_rel}:dokploy")
            if src_unit == "MOD-04.edge":
                home_ctrl_hit = (
                    f"bao.{internal_dom}" in tokens
                    or "modules/stack" in tokens
                    or (
                        tf.name != "locals.tf"
                        and ("dokploy-tcp." in tokens or "dokploy-staging-tcp." in tokens)
                    )
                )
                if home_ctrl_hit:
                    encap_errs.append(f"{stack_rel}/{tf.name}:edge_depends_on_home_ctrl")
                    _add_edge(
                        ir,
                        "unit_converge_dep",
                        "MOD-04.edge",
                        "MOD-04.ctrl",
                        f"{stack_rel}/{tf.name}:home_ctrl_ref",
                    )
            if stack_rel == "stacks/10-base/nodes":
                for vps in sorted(vps_hosts):
                    if f'"{vps}"' in tokens or f"{vps}." in tokens:
                        _add_edge(
                            ir,
                            "unit_converge_dep",
                            "MOD-06.vps",
                            "MOD-04.ctrl",
                            f"{stack_rel}/{tf.name}:registers_{vps}",
                        )
            if stack_rel == "stacks/30-apps/production" and not r028_confirmed:
                for app_name, spec in sorted((facts.get("apps") or {}).items()):
                    if not isinstance(spec, dict):
                        continue
                    prod_host = (spec.get("at") or {}).get("production")
                    if prod_host in vps_hosts and f'"{app_name}"' in tokens:
                        _add_edge(
                            ir,
                            "unit_run_dep",
                            "MOD-06.vps",
                            "MOD-04.ctrl",
                            f"{stack_rel}/{tf.name}:active_vps_app_{app_name}",
                        )
    # Check MOD-08.watchdog worker.js never references home *.in.<domain>.
    watchdog_js = root / "services" / "watchdog" / "worker.js"
    if watchdog_js.is_file():
        wd_txt = watchdog_js.read_text(encoding="utf-8")
        if f".{internal_dom}" in wd_txt or "dokploy00" in wd_txt or "bao." in wd_txt:
            _add_edge(
                ir,
                "unit_run_dep",
                "MOD-08.watchdog",
                "MOD-04.ctrl",
                "services/watchdog/worker.js:home_internal_ref",
            )
            encap_errs.append("services/watchdog/worker.js:references_home_internal_host")
    return encap_errs


def _extract_compose_telemetry_and_vps_edges(
    ir: RepoIR, root: Path, facts: dict[str, Any], *, r028_confirmed: bool
) -> None:
    svc_root = root / "services"
    if not svc_root.is_dir():
        return
    internal_dom = get_internal_domain(facts)
    vps_hosts = {
        n
        for n, m in (facts.get("machines") or {}).items()
        if isinstance(m, dict) and m.get("external")
    }
    for compose in sorted(svc_root.glob("*/compose.yaml")):
        svc_dir = compose.parent.name
        if svc_dir in {"otlp", "analytics", "homer"}:
            continue
        src_unit = "MOD-05.store" if svc_dir == "rustfs" else "MOD-06.prod"
        yerrs: list[str] = []
        try:
            data = strict_yaml_load(compose.read_text(encoding="utf-8"), compose.name, yerrs)
        except Exception:
            continue
        if not isinstance(data, dict) or not isinstance(data.get("services"), dict):
            continue
        for sname, sbody in data["services"].items():
            if not isinstance(sbody, dict):
                continue
            deps = sbody.get("depends_on")
            dep_names: set[str] = set()
            if isinstance(deps, dict):
                dep_names.update(str(k) for k in deps)
            elif isinstance(deps, list):
                dep_names.update(str(x) for x in deps)
            obs_hits = sorted(dep_names & _OBSERVER_CONTAINERS)
            if obs_hits:
                _add_edge(
                    ir,
                    "unit_run_dep",
                    src_unit,
                    "MOD-05.obs",
                    f"services/{svc_dir}/compose.yaml:{sname}:depends_on({obs_hits})",
                )
            hc_text = str(sbody.get("healthcheck") or "")
            if ":4318" in hc_text or "otlp." in hc_text or "openpanel" in hc_text:
                _add_edge(
                    ir,
                    "unit_run_dep",
                    src_unit,
                    "MOD-05.obs",
                    f"services/{svc_dir}/compose.yaml:{sname}:healthcheck_obs_coupling",
                )
        # Check whether an active Ext_VPS app references home internal DNS.
        if not r028_confirmed:
            app_spec = (facts.get("apps") or {}).get(svc_dir)
            if (
                isinstance(app_spec, dict)
                and (app_spec.get("at") or {}).get("production") in vps_hosts
            ):
                if internal_dom in compose.read_text(encoding="utf-8"):
                    _add_edge(
                        ir,
                        "unit_run_dep",
                        "MOD-06.vps",
                        "MOD-04.ctrl",
                        f"services/{svc_dir}/compose.yaml:ext_vps_home_dns",
                    )


def _is_main_ref_conjunctive(cond: str) -> bool:
    """True when github.ref == 'refs/heads/main' is a top-level conjunct with no top-level ||."""
    norm = " ".join(cond.split())
    if not norm:
        return False
    depth = 0
    top_buf: list[str] = []
    for ch in norm:
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth = max(0, depth - 1)
        elif depth == 0:
            top_buf.append(ch)
    top_level = "".join(top_buf)
    if "||" in top_level:
        return False
    return bool(re.match(r"^github\.ref\s*==\s*'refs/heads/main'(\s*&&|$)", norm))


def _is_repo_or_github_tree(root: Path) -> bool:
    return root == REPO_ROOT or (root / "facts.yaml").is_file() or (root / ".github").is_dir()


def _extract_verifier_clean_env(root: Path) -> bool:
    if not _is_repo_or_github_tree(root):
        return True
    wrapper = root / ".github" / "actions" / "iac" / "run_iac_stack.sh"
    if not wrapper.is_file():
        return False
    lines = wrapper.read_text(encoding="utf-8").splitlines()
    in_fn = False
    fn_lines: list[str] = []
    for line in lines:
        if line.startswith("verify_formal_plan()"):
            in_fn = True
        elif in_fn and line.startswith("}"):
            break
        elif in_fn:
            fn_lines.append(line)
    # Strip comment lines and join backslash continuations into single logical commands.
    logical_cmds: list[str] = []
    buf = ""
    for raw_line in fn_lines:
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if stripped.endswith("\\"):
            buf += stripped[:-1] + " "
        else:
            buf += stripped
            logical_cmds.append(buf)
            buf = ""
    if buf:
        logical_cmds.append(buf)
    secret_var_re = re.compile(r"\b[A-Z0-9_]*(TOKEN|SECRET|PASSWORD|API_KEY|ACCESS_KEY)\s*=")
    for cmd in logical_cmds:
        if (
            re.search(r"^\s*env\s+-i\b", cmd)
            and "formal.engine verify-plan" in cmd
            and not secret_var_re.search(cmd)
        ):
            return True
    return False


def _extract_ci_secret_bindings(
    ir: RepoIR, root: Path, facts: dict[str, Any], mods: dict[str, Any]
) -> None:
    b = ir.scalar_bindings
    if not _is_repo_or_github_tree(root):
        b["ci_secrets_ratchet_held"] = True
        b["pre_merge_write_debt_bounded"] = True
        return
    wf_dir = root / ".github" / "workflows"
    if not wf_dir.is_dir():
        b["ci_secrets_ratchet_held"] = False
        b["pre_merge_write_debt_bounded"] = False
        return
    contract = mods.get("ci_secret_contract") or {}
    allow = set(contract.get("bootstrap_allowlist") or ())
    write_caps = set(contract.get("write_capable_secrets") or ())
    rescue_blast = set(contract.get("account_rescue_blast_secrets") or ())
    ceiling = int(contract.get("non_allowlist_ratchet_ceiling", 0))

    all_secrets: set[str] = set()
    pre_merge_write_jobs: list[tuple[str, list[str]]] = []
    has_prt_write = False
    for wf in sorted(wf_dir.glob("*.yml")):
        txt = wf.read_text(encoding="utf-8")
        all_secrets.update(_SECRET_REF_RE.findall(txt))
        try:
            doc = load_yaml_text(txt)
        except yaml.YAMLError:
            continue
        if not isinstance(doc, dict):
            continue
        on_blk = doc.get("on") if "on" in doc else doc.get(True)
        has_pr = False
        has_prt = False
        if isinstance(on_blk, str):
            has_pr = on_blk == "pull_request"
            has_prt = on_blk == "pull_request_target"
        elif isinstance(on_blk, list):
            has_pr = "pull_request" in on_blk
            has_prt = "pull_request_target" in on_blk
        elif isinstance(on_blk, dict):
            has_pr = "pull_request" in on_blk
            has_prt = "pull_request_target" in on_blk
        if not (has_pr or has_prt):
            continue
        for jname, jbody in (doc.get("jobs") or {}).items():
            if not isinstance(jbody, dict):
                continue
            cond = str(jbody.get("if") or "")
            # A job guarded by a top-level refs/heads/main conjunct never executes on PRs.
            if not has_prt and _is_main_ref_conjunctive(cond):
                continue
            # A called workflow's secrets are the calling job's: it has no trigger of its own.
            j_raw = yaml.dump([jbody, local_workflow(root, jbody.get("uses"))])
            j_secs = set(_SECRET_REF_RE.findall(j_raw))
            j_writes = sorted(j_secs & write_caps)
            if j_writes:
                pre_merge_write_jobs.append((f"{wf.name}:{jname}", j_writes))
                if has_prt:
                    has_prt_write = True
                if has_prt or j_secs & rescue_blast:
                    # Only emit blocking damage edge when exceeding baseline debt (Slice 2/3).
                    pass

    non_allow = sorted(all_secrets - allow)
    app_names = {
        str(k).upper()
        for k in (facts.get("apps") or {})
        if str(k).lower() not in _BASELINE_APP_SECRET_NAMES
    }
    new_app_secret_hits = [
        s for s in non_allow if any(f"_{app}_" in f"_{s}_" for app in sorted(app_names))
    ]
    ratchet_ok = len(non_allow) <= ceiling and not new_app_secret_hits
    b["ci_secrets_ratchet_held"] = ratchet_ok
    if not non_allow:
        b["ci_secrets_o1_bounded"] = True
    elif not ratchet_ok:
        b["ci_secrets_o1_bounded"] = False
        ir.fail_context[("R-013", "V-M2-05")] = (
            f"workflow non-allowlist secrets={len(non_allow)} (ceiling={ceiling}), "
            f"new_app_hits={new_app_secret_hits}, non_allow={non_allow}"
        )
    else:
        ir.fail_context[("R-013", "V-M2-05")] = (
            f"baseline debt: {len(non_allow)} non-allowlist secrets await Slice 2/3 convergence"
        )

    total_pm_writes = sum(len(ws) for _j, ws in pre_merge_write_jobs)
    pm_ok = not has_prt_write and len(pre_merge_write_jobs) <= 1 and total_pm_writes <= 4
    b["pre_merge_write_debt_bounded"] = pm_ok
    if not pre_merge_write_jobs:
        b["pre_merge_zero_write_creds"] = True
    elif not pm_ok:
        b["pre_merge_zero_write_creds"] = False
        _add_edge(
            ir,
            "unit_can_damage",
            "MOD-01",
            "MOD-02",
            f"pre_merge_write_creds:{pre_merge_write_jobs}",
        )
        ir.fail_context[("R-017", "V-M2-05")] = (
            f"pre-merge write credentials expanded: {pre_merge_write_jobs}"
        )
    else:
        ir.fail_context[("R-017", "V-M2-05")] = (
            "baseline debt: pre-merge job holds write creds pending Slice 2/3: "
            f"{pre_merge_write_jobs}"
        )


def _extract_storage_and_compute_damage_edges(ir: RepoIR) -> None:
    b = ir.scalar_bindings
    if b.get("worm_machine_token_can_delete") is True:
        _add_edge(ir, "unit_can_damage", "MOD-06.prod", "MOD-08.worm", "worm_token_can_delete")
    if b.get("keep_vms_dual_delete_protected") is False:
        _add_edge(ir, "unit_can_damage", "MOD-05.store", "MOD-03", "missing_delete_protection")
    if b.get("net_gw_balloon") is True or b.get("data_ctrl_balloon") is True:
        _add_edge(ir, "unit_can_damage", "MOD-06.nonprod", "MOD-03", "stateful_or_gw_balloon")
    if b.get("data_db_container_swap") is True:
        _add_edge(
            ir, "unit_can_damage", "MOD-06.prod", "MOD-05.store", "db_container_swap_unlocked"
        )


def _extract_declared_and_flow_unit_edges(
    ir: RepoIR, facts: dict[str, Any], mods: dict[str, Any]
) -> None:
    provider_of: dict[str, str] = {}
    for u in mods.get("units") or ():
        uid = str(u["id"])
        for cap in u.get("provides") or ():
            provider_of[str(cap)] = uid
    for u in mods.get("units") or ():
        uid = str(u["id"])
        for cap in u.get("consumes") or ():
            prov = provider_of.get(str(cap))
            if prov and prov != uid:
                _add_edge(ir, "unit_converge_dep", uid, prov, f"consumes:{cap}")

    machines = facts.get("machines") or {}
    s3_host, s3_port = prod_s3_endpoint(facts)
    bao_host, bao_port = shared_endpoint(facts, "bao")
    for flow in facts.get("flows") or ():
        if not flow.get("enabled", True):
            continue
        src = str(flow.get("from") or "")
        dst = str(flow.get("to") or "")
        ports = set(flow.get("ports") or ())
        src_spec = machines.get(src)
        if not isinstance(src_spec, dict):
            continue
        src_unit = _TIER_TO_UNIT.get(str(src_spec.get("tier") or ""))
        if not src_unit or src == dst:
            continue
        if dst == s3_host and s3_port in ports:
            _add_edge(ir, "unit_run_dep", src_unit, "MOD-05.store", f"flow:{src}->{dst}:{s3_port}")
        if dst == bao_host and bao_port in ports:
            _add_edge(ir, "unit_run_dep", src_unit, "MOD-04.ctrl", f"flow:{src}->{dst}:{bao_port}")


def _built_mechanism_tokens(root: Path) -> set[str]:
    """Return mechanism tokens present in operational repo files."""
    if not any((root / d).is_dir() for d in _OPERATIONAL_CODE_DIRS):
        return set(_UNBUILT_MECHANISM_TOKENS)
    found: set[str] = set()
    for sub in _OPERATIONAL_CODE_DIRS:
        base = root / sub
        if not base.is_dir():
            continue
        for p in base.rglob("*"):
            if not p.is_file() or p.suffix not in {".py", ".sh", ".yml", ".yaml", ".tf"}:
                continue
            txt = p.read_text(encoding="utf-8", errors="ignore")
            for tok in _UNBUILT_MECHANISM_TOKENS:
                if tok in txt:
                    found.add(tok)
            if len(found) == len(_UNBUILT_MECHANISM_TOKENS):
                return found
    return found


def extract_facet_prose_drift(
    mods: dict[str, Any], facts: dict[str, Any], *, root: Path | None = None
) -> list[str]:
    """Fail if modules.yaml facets cite retired terms, stale RAM, or uncited unbuilt design."""
    machines = {str(k).lower(): v for k, v in (facts.get("machines") or {}).items()}
    host_alt = "|".join(re.escape(h) for h in sorted(machines, key=len, reverse=True))
    host_re = re.compile(rf"\b({host_alt})\b", re.IGNORECASE) if machines else None
    built_tokens = (
        _built_mechanism_tokens(root) if root is not None else set(_UNBUILT_MECHANISM_TOKENS)
    )
    errs: list[str] = []
    for u in mods.get("units") or ():
        uid = str(u.get("id") or "")
        facets = u.get("facets") or {}
        if not isinstance(facets, dict):
            continue
        for fname, raw_val in facets.items():
            txt = str(raw_val or "")
            low = txt.lower()
            for term in _RETIRED_FACET_TERMS:
                if term in low:
                    errs.append(f"retired_term:{uid}.facets.{fname}:{term}")
            for tok in _UNBUILT_MECHANISM_TOKENS:
                if tok in txt and tok not in built_tokens and not _ISSUE_REF_RE.search(txt):
                    errs.append(f"unbuilt_without_issue:{uid}.facets.{fname}:{tok}")
            if host_re is None or fname != "compute":
                continue
            for clause in re.split(r"[;]|(?<![.\d])\.(?![.\d])", txt):
                for m in _FACET_RAM_RE.finditer(clause):
                    hosts = [hm.group(1).lower() for hm in host_re.finditer(clause[: m.start()])]
                    if not hosts:
                        continue
                    host = hosts[-1]
                    mspec = machines.get(host)
                    if not isinstance(mspec, dict):
                        continue
                    span = m.group("span_ram") or m.group("single_ram")
                    ram = mspec.get("ram_gb")
                    min_ram = mspec.get("min_ram_gb")
                    if ".." in span:
                        lo, hi = (int(x) for x in span.split("..", 1))
                        if lo != min_ram or hi != ram:
                            errs.append(
                                f"ram_drift:{uid}.facets.{fname}:{host}={span}!={min_ram}..{ram}"
                            )
                    elif int(span) != ram:
                        errs.append(f"ram_drift:{uid}.facets.{fname}:{host}={span}!={ram}")
    return errs


def extract_module_contracts(
    ir: RepoIR,
    root: Path = REPO_ROOT,
    laws: list[dict[str, Any]] | None = None,
) -> None:
    """Populate module partition, encapsulation, verifier isolation, CI secret, and unit edges."""
    by_id = {str(law["id"]): law for law in (laws or ())}
    r028_confirmed = (by_id.get("R-028") or {}).get("status") == "Confirmed"
    mods = load_modules()

    partition_errs = (
        _extract_path_partition(root, mods)
        if (root == REPO_ROOT or (root / "facts.yaml").is_file())
        else []
    )
    facet_errs = extract_facet_prose_drift(mods, ir.facts, root=root)
    _extract_declared_and_flow_unit_edges(ir, ir.facts, mods)
    encap_errs = _extract_stack_edges_and_encap(
        ir, root, ir.facts, r028_confirmed=r028_confirmed
    )
    extract_env_graph(ir, root)  # a tree without env data binds an empty graph
    _extract_compose_telemetry_and_vps_edges(
        ir, root, ir.facts, r028_confirmed=r028_confirmed
    )
    clean_env_ok = _extract_verifier_clean_env(root)
    _extract_ci_secret_bindings(ir, root, ir.facts, mods)
    _extract_storage_and_compute_damage_edges(ir)

    b = ir.scalar_bindings
    b["module_partition_clean"] = not partition_errs and not facet_errs
    b["module_encapsulation_clean"] = not encap_errs
    b["verifier_clean_env_isolated"] = clean_env_ok
    if partition_errs or encap_errs or facet_errs:
        ir.fail_context[("R-016", "V-M2-07")] = (
            f"module contract violations: partition={partition_errs} "
            f"encap={encap_errs} facets={facet_errs}"
        )
    if not clean_env_ok:
        ir.fail_context[("R-017", "V-M1-01")] = (
            "run_iac_stack.sh verify_formal_plan must isolate verifier via env -i"
        )
