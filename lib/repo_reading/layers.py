"""Which unit of formal/pinned/modules.yaml owns a file and depends on which.

The edge readers write into `ir.unit_edges_by_kind`, so any holder of that mapping will do.
`resolve_path_owner` and `compute_stratum_poset` are copies from the locked engine and are the
ones to keep when it goes.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

import networkx as nx

from lib.repo_reading.hcl import extract_hcl_providers, load_hcl_file, walk_hcl_tokens
from lib.ssot import get_internal_domain, prod_s3_endpoint, shared_endpoint
from lib.strict_yaml import strict_yaml_load

_TIER_TO_UNIT = {
    "prod_app": "MOD-06.prod",
    "shared_data": "MOD-05.store",
    "nonprod_app": "MOD-06.nonprod",
    "bot_sandbox": "MOD-07",
    "net_gateway": "MOD-03",
    "deploy_ctrl": "MOD-04.ctrl",
    "external_vps": "MOD-06.vps",
}

_OBSERVER_CONTAINERS = frozenset(
    {"signoz", "otel-collector", "op-dashboard", "op-api", "op-worker", "homer"}
)

_STACK_UNITS = (
    ("stacks/00-foundation", "MOD-03"),
    ("stacks/10-base/nodes", "MOD-04.ctrl"),
    ("stacks/10-base", "MOD-04.edge"),
    ("stacks/15-secrets/prod", "MOD-04.ctrl"),
    ("stacks/20-platform", "MOD-04.ctrl"),
    ("stacks/30-apps/production", "MOD-04.ctrl"),
    ("stacks/30-apps/staging", "MOD-04.ctrl"),
)


def add_edge(ir: Any, kind: str, src: str, dst: str, reason: str) -> None:
    if src == dst:
        return
    ir.unit_edges_by_kind[kind].setdefault((src, dst), reason)


def extract_stack_edges_and_encap(
    ir: Any, root: Path, facts: dict[str, Any], *, r028_confirmed: bool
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
                add_edge(ir, "unit_converge_dep", src_unit, "MOD-02", f"{stack_rel}:proxmox")
            if "cloudflare" in providers:
                add_edge(ir, "unit_converge_dep", src_unit, "MOD-01", f"{stack_rel}:cloudflare")
            if "vault" in providers:
                add_edge(ir, "unit_converge_dep", src_unit, "MOD-04.ctrl", f"{stack_rel}:vault")
                if src_unit == "MOD-04.edge":
                    encap_errs.append(f"{stack_rel}/{tf.name}:edge_uses_vault_provider")
            if "dokploy" in providers:
                encap_errs.append(f"{stack_rel}/{tf.name}:dokploy_provider_outside_modules_stack")
                add_edge(ir, "unit_converge_dep", src_unit, "MOD-04.ctrl", f"{stack_rel}:dokploy")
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
                    add_edge(
                        ir,
                        "unit_converge_dep",
                        "MOD-04.edge",
                        "MOD-04.ctrl",
                        f"{stack_rel}/{tf.name}:home_ctrl_ref",
                    )
            if stack_rel == "stacks/10-base/nodes":
                for vps in sorted(vps_hosts):
                    if f'"{vps}"' in tokens or f"{vps}." in tokens:
                        add_edge(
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
                        add_edge(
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
            add_edge(
                ir,
                "unit_run_dep",
                "MOD-08.watchdog",
                "MOD-04.ctrl",
                "services/watchdog/worker.js:home_internal_ref",
            )
            encap_errs.append("services/watchdog/worker.js:references_home_internal_host")
    return encap_errs


def extract_compose_edges(
    ir: Any, root: Path, facts: dict[str, Any], *, r028_confirmed: bool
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
                add_edge(
                    ir,
                    "unit_run_dep",
                    src_unit,
                    "MOD-05.obs",
                    f"services/{svc_dir}/compose.yaml:{sname}:depends_on({obs_hits})",
                )
            hc_text = str(sbody.get("healthcheck") or "")
            if ":4318" in hc_text or "otlp." in hc_text or "openpanel" in hc_text:
                add_edge(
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
                    add_edge(
                        ir,
                        "unit_run_dep",
                        "MOD-06.vps",
                        "MOD-04.ctrl",
                        f"services/{svc_dir}/compose.yaml:ext_vps_home_dns",
                    )


def is_main_ref_conjunctive(cond: str) -> bool:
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


def extract_declared_and_flow_unit_edges(
    ir: Any, facts: dict[str, Any], mods: dict[str, Any]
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
                add_edge(ir, "unit_converge_dep", uid, prov, f"consumes:{cap}")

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
            add_edge(ir, "unit_run_dep", src_unit, "MOD-05.store", f"flow:{src}->{dst}:{s3_port}")
        if dst == bao_host and bao_port in ports:
            add_edge(ir, "unit_run_dep", src_unit, "MOD-04.ctrl", f"flow:{src}->{dst}:{bao_port}")


def resolve_path_owner(rel_posix: str, modules_doc: dict[str, Any]) -> tuple[str | None, list[str]]:
    """Resolve the single owning unit via longest-prefix matching (trailing '/' = dir prefix)."""
    matches: list[tuple[int, str, str]] = []
    for u in modules_doc.get("units") or ():
        uid = str(u["id"])
        for pat in u.get("owned_paths") or ():
            if pat.endswith("/"):
                if rel_posix.startswith(pat):
                    matches.append((len(pat), uid, pat))
            elif rel_posix == pat:
                matches.append((len(pat) + 10000, uid, pat))
    if not matches:
        return None, []
    best_len = max(m[0] for m in matches)
    winners = sorted({m[1] for m in matches if m[0] == best_len})
    if len(winners) > 1:
        return None, winners
    return winners[0], winners


def compute_stratum_poset(modules_doc: dict[str, Any]) -> dict[str, set[str]]:
    """Return {unit_id: {other_unit_id | stratum(other) <= stratum(unit_id)}}."""
    strata = modules_doc.get("strata") or {}
    g = nx.DiGraph()
    g.add_nodes_from(strata.keys())
    for sid, sdef in strata.items():
        for below_id in sdef.get("below") or ():
            if below_id in strata:
                g.add_edge(below_id, sid)
    if not nx.is_directed_acyclic_graph(g):
        raise ValueError("stratum poset must be acyclic")
    units = modules_doc.get("units") or []
    by_stratum: dict[str, list[str]] = {}
    for u in units:
        by_stratum.setdefault(str(u["stratum"]), []).append(str(u["id"]))
    out: dict[str, set[str]] = {}
    for u in units:
        uid = str(u["id"])
        st = str(u["stratum"])
        below_or_eq_strata = {st} | nx.ancestors(g, st)
        out[uid] = {
            peer for b_st in below_or_eq_strata for peer in by_stratum.get(b_st, ())
        }
    return out
