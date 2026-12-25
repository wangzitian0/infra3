"""Single authoritative accessor layer over facts.yaml (zero duplicate constants)."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any, TypeGuard

import yaml

REPO_ROOT = Path(__file__).resolve().parents[1]
FACTS_PATH = REPO_ROOT / "facts.yaml"
NAMES_PATH = REPO_ROOT / "names.json"
PRODUCTION_PATH = REPO_ROOT / "production.json"


def load_facts(path: Path = FACTS_PATH) -> dict[str, Any]:
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError(f"{path} must parse to a YAML mapping")
    return data


VALID_TIERS = frozenset(
    {
        "net_gateway",
        "deploy_ctrl",
        "shared_data",
        "prod_app",
        "nonprod_app",
        "bot_sandbox",
        "external_vps",
    }
)
FOLLOW_MAIN_TIERS = frozenset({"nonprod_app", "bot_sandbox"})
REQUIRED_KEEP_TIERS = frozenset({"deploy_ctrl", "shared_data", "prod_app"})
KEEP_TRUE_TIERS = frozenset({"deploy_ctrl", "shared_data", "prod_app", "external_vps"})
PRODUCTION_PINNED_TIERS = frozenset(
    {"net_gateway", "deploy_ctrl", "shared_data", "prod_app", "external_vps"}
)
THIN_POOL_DEFAULT_MAX_RATIO = 0.85
OUT_OF_POOL_HOSTS = frozenset({"ops00", "pve_host", "pve", "router", "ont"})
RETIRED_RUNNER_RE = re.compile(r"^(?:runner|ci[-_]?runner)\d*\Z", re.IGNORECASE)


def is_strict_int(val: Any) -> TypeGuard[int]:
    """Return True iff val is an int and not a bool."""
    return isinstance(val, int) and not isinstance(val, bool)


def get_internal_domain(facts: dict[str, Any]) -> str:
    """Derive internal DNS suffix strictly from facts['domain'] unless explicitly overridden."""
    explicit = facts.get("internal_domain")
    if isinstance(explicit, str) and explicit.strip():
        return explicit.strip()
    return f"in.{facts['domain']}"


def get_shared_internal_host(name: str, spec: dict[str, Any], facts: dict[str, Any]) -> str:
    """Derive shared service internal FQDN from internal_label and get_internal_domain."""
    explicit = spec.get("internal_host")
    if isinstance(explicit, str) and explicit.strip():
        return explicit.strip()
    label = spec.get("internal_label") or name
    return f"{label}.{get_internal_domain(facts)}"


def machines_by_tier(facts: dict[str, Any], tiers: str | frozenset[str] | set[str]) -> list[str]:
    target = {tiers} if isinstance(tiers, str) else set(tiers)
    return [
        name
        for name, spec in (facts.get("machines") or {}).items()
        if isinstance(spec, dict) and spec.get("tier") in target
    ]


def shared_endpoint(facts: dict[str, Any], key: str) -> tuple[str, int]:
    spec = facts["shared"][key]
    return str(spec["at"]), int(spec["port"])


def prod_s3_endpoint(facts: dict[str, Any]) -> tuple[str, int]:
    rustfs = facts["apps"]["rustfs"]
    return str(rustfs["at"]["production"]), int(rustfs.get("port", 9000))


def all_deploy_ctrl_endpoints(facts: dict[str, Any]) -> list[tuple[str, int]]:
    """Return (host, control_port) for every declared deploy_ctrl machine."""
    ctrls = sorted(machines_by_tier(facts, "deploy_ctrl"))
    if not ctrls:
        raise KeyError("facts.yaml defines no machine with tier 'deploy_ctrl'")
    return [(ctrl, int(facts["machines"][ctrl].get("control_port", 3000))) for ctrl in ctrls]


def dns_port(facts: dict[str, Any]) -> int:
    net_gws = machines_by_tier(facts, "net_gateway")
    if net_gws:
        val = facts["machines"][net_gws[0]].get("dns_port")
        if is_strict_int(val):
            return val
    return 53


def vps_canary_allowlist(facts: dict[str, Any]) -> dict[str, frozenset[int]]:
    """Derive exact VPS canary inbound allowlist dynamically from facts.yaml."""
    mapping: dict[str, set[int]] = {}
    for gw in machines_by_tier(facts, "net_gateway"):
        mapping.setdefault(gw, set()).add(dns_port(facts))
    if "bao" in (facts.get("shared") or {}):
        bao_host, bao_port = shared_endpoint(facts, "bao")
        mapping.setdefault(bao_host, set()).add(bao_port)
    if "otlp" in (facts.get("shared") or {}):
        otlp_host, otlp_port = shared_endpoint(facts, "otlp")
        mapping.setdefault(otlp_host, set()).add(otlp_port)
    if "rustfs" in (facts.get("apps") or {}):
        s3_host, s3_port = prod_s3_endpoint(facts)
        mapping.setdefault(s3_host, set()).add(s3_port)
    return {host: frozenset(ports) for host, ports in mapping.items()}


def compute_ram_summary(facts: dict[str, Any]) -> dict[str, int]:
    """Single calculation of host, ops00, net pool budget, min/max RAM, and vCPU bounds."""
    cap = facts["capacity"]
    machines = facts["machines"]
    host_ram = int(cap["host_ram_gb"])
    ops_ram = int(cap.get("ops00_ram_gb", 0))
    usable_ram = int(cap["total_ram_gb"])
    cluster_vcpu = int(cap.get("cluster_vcpu_limit", 8))

    pool_min = 0
    pool_max = 0
    max_vcpu = 0
    for spec in machines.values():
        if spec.get("external"):
            continue
        m_max = int(spec.get("max_ram_gb", spec.get("ram_gb", 0)))
        m_min = int(spec.get("min_ram_gb", spec.get("ram_gb", m_max)))
        pool_min += m_min
        pool_max += m_max
        max_vcpu = max(max_vcpu, int(spec.get("cpu", 0)))

    pool_budget = usable_ram - host_ram - ops_ram
    return {
        "host_ram_gb": host_ram,
        "ops00_ram_gb": ops_ram,
        "pool_ram_budget_gb": pool_budget,
        "pool_floor_limit_gb": (pool_budget * 2) // 3,
        "pool_ceil_limit_gb": (pool_budget * 4) // 3,
        "pool_min_ram_gb": pool_min,
        "pool_max_ram_gb": pool_max,
        "guest_min_ram_gb": ops_ram + pool_min,
        "guest_max_ram_gb": ops_ram + pool_max,
        "total_min_ram_gb": host_ram + ops_ram + pool_min,
        "total_max_ram_gb": host_ram + ops_ram + pool_max,
        "usable_ram_gb": usable_ram,
        "cluster_vcpu_limit": cluster_vcpu,
        "max_vm_vcpu": max_vcpu,
    }


def compute_disk_summary(facts: dict[str, Any]) -> dict[str, Any]:
    """Single calculation of committed thin-pool disk usage and limit from facts.yaml."""
    cap = facts["capacity"]
    ops_disk = int(cap.get("ops00_disk_gib", 0))
    total_disk = int(cap["host_backup_disk_gib"]) + ops_disk
    for spec in facts["machines"].values():
        if spec.get("external"):
            continue
        total_disk += int(spec.get("disk_gib", 0))
        for extra in spec.get("extra_disks") or ():
            total_disk += int(extra.get("size_gib", 0))
    thin_pool = int(cap["thin_pool_gib"])
    max_ratio = float(cap.get("thin_pool_max_ratio", THIN_POOL_DEFAULT_MAX_RATIO))
    return {
        "ops00_disk_gib": ops_disk,
        "total_disk_gib": total_disk,
        "thin_pool_gib": thin_pool,
        "thin_pool_max_ratio": max_ratio,
        "thin_pool_max_pct": int(round(max_ratio * 100)),
        "max_disk_gib": thin_pool * max_ratio,
    }
