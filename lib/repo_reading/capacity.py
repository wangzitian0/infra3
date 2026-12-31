"""The memory, disk and address budget of the machines of facts.yaml."""

from __future__ import annotations

import ipaddress
from typing import Any

from lib.repo_reading.inventory import (
    REQUIRED_KEEP_TIERS,
    VALID_TIERS,
    compute_disk_summary,
    compute_ram_summary,
    record_ir_error,
)
from lib.ssot import FOLLOW_MAIN_TIERS, is_strict_int, machines_by_tier

_REQUIRED_POS_CAP_KEYS = (
    "host_ram_gb",
    "ops00_ram_gb",
    "ops00_disk_gib",
    "total_ram_gb",
    "cluster_vcpu_limit",
    "thin_pool_gib",
    "host_backup_disk_gib",
)


def extract_capacity(ir: Any) -> None:
    facts, priors = ir.facts, ir.priors
    cap = facts.get("capacity") or {}
    cap_errs: list[str] = []
    for key in _REQUIRED_POS_CAP_KEYS:
        val = cap.get(key)
        if not is_strict_int(val) or val <= 0:
            cap_errs.append(f"capacity.{key} must be an explicit positive integer (got {val!r})")
    if "ops00_min_ram_gb" in cap:
        cap_errs.append(
            "capacity.ops00_min_ram_gb is retired; ops00 is fixed out-of-pool overhead (R-026)"
        )
    b = ir.scalar_bindings
    if cap_errs:
        for msg in cap_errs:
            record_ir_error(ir, "R-026", "V-M2-01", msg)
        b["host_backup_disk_gib"] = (
            int(cap["host_backup_disk_gib"])
            if is_strict_int(cap.get("host_backup_disk_gib"))
            else 0
        )
        return

    machines = facts["machines"]
    ram = compute_ram_summary(facts)
    disk = compute_disk_summary(facts)
    pve_p = priors["vendor_and_platform_priors"]["proxmox_memory_and_lvm_thin"]
    b["host_usable_ram_gb"] = ram["usable_ram_gb"]
    b["prior_host_usable_ram_gb"] = int(pve_p["host_usable_ram_gb_const"])
    b["host_cluster_vcpu"] = ram["cluster_vcpu_limit"]
    b["prior_host_cluster_vcpu"] = int(pve_p["host_cluster_vcpu_const"])
    b["max_vm_vcpu"] = ram["max_vm_vcpu"]
    b["host_reserved_ram_gb"] = ram["host_ram_gb"]
    b["ops00_ram_gb"] = ram["ops00_ram_gb"]
    b["pool_min_ram_gb"] = ram["pool_min_ram_gb"]
    b["pool_max_ram_gb"] = ram["pool_max_ram_gb"]
    b["guest_min_ram_gb"] = ram["guest_min_ram_gb"]
    b["guest_max_ram_gb"] = ram["guest_max_ram_gb"]
    b["total_min_ram_gb"] = ram["total_min_ram_gb"]
    b["total_max_ram_gb"] = ram["total_max_ram_gb"]
    b["total_disk_gib"] = int(disk["total_disk_gib"])
    b["thin_pool_gib"] = int(disk["thin_pool_gib"])
    b["thin_pool_max_pct"] = min(int(pve_p["thin_pool_max_pct"]), int(disk["thin_pool_max_pct"]))
    b["host_backup_disk_gib"] = int(cap["host_backup_disk_gib"])
    ir.assume(
        "vps_restore_drills_before_wipe",
        2,
        "M3 VPS cutover restore drills pending V-M3-07 execution (R-026)",
    )

    top_names = machines_by_tier(facts, {"prod_app", "net_gateway"})
    lower_names = [
        n for n, m in machines.items() if not m.get("external") and n not in set(top_names)
    ]
    b["prod_cpu_weight"] = min((int(machines[n].get("weight", 0)) for n in top_names), default=0)
    b["nonprod_cpu_weight"] = max(
        (int(machines[n].get("weight", 0)) for n in lower_names), default=0
    )
    net_gws = set(machines_by_tier(facts, "net_gateway"))
    stateful = machines_by_tier(facts, {"shared_data", "prod_app", "deploy_ctrl"})
    burst = machines_by_tier(facts, FOLLOW_MAIN_TIERS)
    b["net_gw_balloon"] = any(
        bool(machines[n].get("balloon"))
        or int(machines[n].get("min_ram_gb", machines[n].get("ram_gb", 0)))
        != int(machines[n].get("ram_gb", 0))
        for n in net_gws
    )
    b["net_gw_swap_gb"] = max((int(machines[n].get("swap_gib", 0)) for n in net_gws), default=0)
    b["data_ctrl_balloon"] = any(
        bool(machines[n].get("balloon"))
        or int(machines[n].get("min_ram_gb", machines[n].get("ram_gb", 0)))
        != int(machines[n].get("ram_gb", 0))
        for n in stateful
    )
    b["burst_balloon"] = (
        all(
            bool(machines[n].get("balloon"))
            and int(machines[n].get("min_ram_gb", machines[n].get("ram_gb", 0)))
            < int(machines[n].get("ram_gb", 0))
            for n in burst
        )
        if burst
        else False
    )
    b["burst_swap_gb"] = min((int(machines[n].get("swap_gib", 0)) for n in burst), default=0)
    ir.assume(
        "burst_container_dynamic_overcommit",
        False,
        "guest container cgroup dynamic overcommit pending runtime probe (R-026)",
    )

    vm_net = ipaddress.ip_network(facts["networks"]["vm_internal"]["cidr"])
    wg_net = ipaddress.ip_network(facts["networks"]["wireguard"]["cidr"])
    res_egress_raw = facts["networks"].get("reserved_egress_vm")
    res_egress = ipaddress.ip_address(str(res_egress_raw)) if res_egress_raw else None
    res_wg = {
        ipaddress.ip_address(str(v))
        for v in (facts["networks"]["wireguard"].get("reserved") or {}).values()
    }
    for req_tier in sorted(REQUIRED_KEEP_TIERS):
        if not machines_by_tier(facts, req_tier):
            record_ir_error(
                ir, "R-026", "V-M2-01", f"tier {req_tier!r} must declare at least one machine"
            )
    seen_vm: dict[Any, str] = {}
    seen_wg: dict[Any, str] = {}
    for name, m in machines.items():
        if m.get("tier") not in VALID_TIERS:
            record_ir_error(
                ir,
                "R-026",
                "V-M2-01",
                f"machine {name!r} must declare a valid tier (got {m.get('tier')!r})",
            )
        if "wg_ip" in m:
            wg_ip = ipaddress.ip_address(str(m["wg_ip"]))
            if wg_ip not in wg_net:
                record_ir_error(
                    ir, "R-026", "V-M2-01", f"machine {name!r} wg_ip {wg_ip} outside {wg_net}"
                )
            if wg_ip in res_wg:
                record_ir_error(
                    ir,
                    "R-026",
                    "V-M2-01",
                    f"machine {name!r} wg_ip {wg_ip} collides with reserved WireGuard IP",
                )
            if wg_ip in seen_wg:
                record_ir_error(
                    ir, "R-026", "V-M2-01", f"duplicate wg_ip {wg_ip}: {seen_wg[wg_ip]} and {name}"
                )
            seen_wg[wg_ip] = name
        if m.get("external"):
            continue
        m_ram = m.get("ram_gb")
        if not is_strict_int(m_ram) or m_ram < 1:
            record_ir_error(
                ir,
                "R-026",
                "V-M2-01",
                f"machine {name!r} ram_gb must be an integer >= 1 (got {m_ram!r})",
            )
        if "max_ram_gb" in m:
            record_ir_error(
                ir,
                "R-026",
                "V-M2-01",
                f"machine {name!r} must use ram_gb (not max_ram_gb) to match OpenTofu locals.tf",
            )
        if "min_ram_gb" in m:
            m_min = m.get("min_ram_gb")
            if not is_strict_int(m_min) or m_min < 1 or (is_strict_int(m_ram) and m_min > m_ram):
                record_ir_error(
                    ir,
                    "R-026",
                    "V-M2-01",
                    f"machine {name!r} min_ram_gb must be in [1, ram_gb] (got {m_min!r})",
                )
        vm_ip = ipaddress.ip_address(str(m["ip"]))
        if vm_ip in seen_vm:
            record_ir_error(
                ir, "R-026", "V-M2-01", f"duplicate ip {vm_ip}: {seen_vm[vm_ip]} and {name}"
            )
        if vm_ip not in vm_net:
            record_ir_error(ir, "R-026", "V-M2-01", f"machine {name!r} ip {vm_ip} outside {vm_net}")
        if res_egress and vm_ip == res_egress:
            record_ir_error(
                ir,
                "R-026",
                "V-M2-01",
                f"machine {name!r} ip {vm_ip} collides with reserved_egress_vm",
            )
        seen_vm[vm_ip] = name
