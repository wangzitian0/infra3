"""Stage 1 M3 cutover gate fact extractors (V-M3-00..05) using stdlib ipaddress."""

from __future__ import annotations

import ipaddress
import json
import re
from pathlib import Path

from formal.engine.paths import NAMES_PATH, PRODUCTION_PATH, REPO_ROOT
from formal.engine.registry import RepoIR
from formal.model.extractors.release_train import RELEASE_TASKS, RELEASE_TRAIN_HOOKS

__all__ = ["extract_m3_gate_facts"]

_IPV4_TOKEN_RE = re.compile(r"(?<![0-9.])(?:\d{1,3}\.){3}\d{1,3}(?![0-9.])")
_SHA256_DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}\Z")


def extract_m3_gate_facts(
    ir: RepoIR,
    root: Path = REPO_ROOT,
    production_path: Path = PRODUCTION_PATH,
) -> None:
    """Populate Stage 1 facts for M3 migration and cutover gates (V-M3-00..05)."""
    facts = ir.facts
    b = ir.scalar_bindings
    machines = facts.get("machines") or {}
    prod_hosts = {
        n for n, m in machines.items() if isinstance(m, dict) and m.get("tier") == "prod_app"
    }
    data_hosts = {
        n for n, m in machines.items() if isinstance(m, dict) and m.get("tier") == "shared_data"
    }
    vps_hosts = {n for n, m in machines.items() if isinstance(m, dict) and m.get("external")}

    # V-M3-00 (R-011): one-way home->VPS SSH migration flows only.
    mig_flows = [f for f in (facts.get("flows") or ()) if f.get("phase") == "m3_migration"]
    m3_ssh_ok = bool(mig_flows) and all(
        f.get("from") in (prod_hosts | data_hosts)
        and f.get("to") in vps_hosts
        and f.get("ports") == [22]
        for f in mig_flows
    )
    b["m3_migration_one_way_ssh_only"] = m3_ssh_ok
    if not m3_ssh_ok:
        ir.fail_context[("R-011", "V-M3-00")] = (
            f"m3_migration flows must be one-way prod/data->VPS on port 22: {mig_flows}"
        )

    # V-M3-01 (R-012): zero hardcoded private/LAN/WG IPv4 literals in service compose files.
    declared_nets = [
        ipaddress.ip_network(str(net_cfg["cidr"]), strict=False)
        for net_cfg in (facts.get("networks") or {}).values()
        if isinstance(net_cfg, dict) and net_cfg.get("cidr")
    ]
    ip_hits: list[str] = []
    svc_root = root / "services"
    if svc_root.is_dir():
        for compose in sorted(svc_root.glob("*/compose.yaml")):
            text = compose.read_text(encoding="utf-8")
            for tok in _IPV4_TOKEN_RE.findall(text):
                try:
                    ip = ipaddress.IPv4Address(tok)
                except ipaddress.AddressValueError:
                    continue
                if (
                    ip.is_private and not ip.is_loopback and not ip.is_unspecified
                ) or any(ip in net for net in declared_nets):
                    ip_hits.append(f"{compose.relative_to(root).as_posix()}:{ip}")
    b["compose_hardcoded_internal_ip_count"] = len(ip_hits)
    if ip_hits:
        ir.fail_context[("R-012", "V-M3-01")] = f"hardcoded internal IPs in compose: {ip_hits}"

    # V-M3-02 (R-015): portal uses Cloudflare Access (human) and zero authentik.
    portal_access = ((facts.get("apps") or {}).get("portal") or {}).get("access")
    b["portal_uses_cloudflare_access"] = portal_access == "human"
    if portal_access != "human":
        ir.fail_context[("R-015", "V-M3-02")] = (
            f"apps.portal.access must be 'human' (got {portal_access!r})"
        )

    # V-M3-03 (R-026): dedicated production RustFS disk isolated on data00.
    rustfs_at = ((facts.get("apps") or {}).get("rustfs") or {}).get("at") or {}
    data_rustfs_gib = 0
    if rustfs_at.get("production") == "data00" and rustfs_at.get("staging") != "data00":
        rustfs_disks = [
            int(disk.get("size_gib") or 0)
            for disk in ((machines.get("data00") or {}).get("extra_disks") or ())
            if isinstance(disk, dict) and disk.get("name") == "rustfs"
        ]
        data_rustfs_gib = rustfs_disks[0] if len(rustfs_disks) == 1 else 0
    b["prod_s3_dedicated_disk_gib"] = data_rustfs_gib
    if data_rustfs_gib < 300:
        ir.fail_context[("R-026", "V-M3-03")] = (
            f"data00 dedicated rustfs disk must be >= 300 GiB (got {data_rustfs_gib})"
        )

    # V-M3-04 (R-020): staging benchmark hook wired to a dataset-requiring task.
    bench_tasks = RELEASE_TRAIN_HOOKS.get(("staging", "benchmark", "op"), ())
    post_tasks = RELEASE_TRAIN_HOOKS.get(("staging", "deploy", "post"), ())
    bench_ok = bool(post_tasks) and any(
        t in RELEASE_TASKS and RELEASE_TASKS[t].needs_dataset for t in bench_tasks
    )
    b["staging_benchmark_hook_wired"] = bench_ok
    if not bench_ok:
        ir.fail_context[("R-020", "V-M3-04")] = (
            "RELEASE_TRAIN_HOOKS[('staging','benchmark','op')] must wire dataset benchmark task"
        )

    # V-M3-05 (R-018): every enabled public route resolves in names.json and pins prod digests.
    pub_routes = [str(k) for k in (facts.get("public_routes") or ())]
    routes_ok = True
    route_errs: list[str] = []
    if pub_routes:
        names_file = root / "names.json"
        if not names_file.is_file() and root == REPO_ROOT:
            names_file = NAMES_PATH
        try:
            names_doc = json.loads(names_file.read_text(encoding="utf-8"))
            prod_doc = json.loads(production_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            routes_ok = False
            route_errs.append(f"failed to load names/production json: {type(exc).__name__}")
        else:
            shared_cands = {
                k for k, s in (names_doc.get("shared") or {}).items() if s.get("public_label")
            } | {
                f"{k}:ingest"
                for k, s in (names_doc.get("shared") or {}).items()
                if s.get("ingest_host")
            }
            inst_map = names_doc.get("instances") or {}
            prod_apps = prod_doc.get("apps") or {}
            for rk in pub_routes:
                if rk in shared_cands:
                    continue
                inst = inst_map.get(rk)
                if not isinstance(inst, dict) or not inst.get("domain"):
                    route_errs.append(f"unknown_public_route:{rk}")
                    continue
                mach = str(inst.get("machine") or "")
                if (machines.get(mach) or {}).get("external"):
                    route_errs.append(f"external_public_route:{rk}")
                    continue
                if inst.get("env") == "production":
                    app_key = str(inst.get("app") or "")
                    pin = prod_apps.get(app_key)
                    imgs = (pin or {}).get("images") if isinstance(pin, dict) else None
                    if not isinstance(imgs, dict) or not imgs or not all(
                        isinstance(d, str) and _SHA256_DIGEST_RE.match(d) for d in imgs.values()
                    ):
                        route_errs.append(f"unpinned_prod_route:{rk}({app_key})")
            routes_ok = not route_errs
    b["public_routes_pinned_in_production"] = routes_ok
    if not routes_ok:
        ir.fail_context[("R-018", "V-M3-05")] = f"public route pin violations: {route_errs}"
