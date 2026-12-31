"""What facts.yaml and production.json add up to."""

from __future__ import annotations

import json
import re
import subprocess
from pathlib import Path
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator, model_validator

from lib.ssot import (
    PRODUCTION_PATH,
    REPO_ROOT,
    is_strict_int,
    machines_by_tier,
    prod_s3_endpoint,
    shared_endpoint,
)

VALID_TIERS = frozenset({
    "net_gateway", "deploy_ctrl", "shared_data", "prod_app",
    "nonprod_app", "bot_sandbox", "external_vps",
})
REQUIRED_KEEP_TIERS = frozenset({"deploy_ctrl", "shared_data", "prod_app"})
KEEP_TRUE_TIERS = frozenset({"deploy_ctrl", "shared_data", "prod_app", "external_vps"})
PRODUCTION_PINNED_TIERS = frozenset({
    "net_gateway", "deploy_ctrl", "shared_data", "prod_app", "external_vps",
})
THIN_POOL_DEFAULT_MAX_RATIO = 0.85
OUT_OF_POOL_HOSTS = frozenset({"ops00", "pve_host", "pve", "router", "ont"})
RETIRED_RUNNER_RE = re.compile(r"^(?:runner|ci[-_]?runner)\d*\Z", re.IGNORECASE)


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
    for section, key, getter in (
        ("shared", "bao", lambda f: shared_endpoint(f, "bao")),
        ("shared", "otlp", lambda f: shared_endpoint(f, "otlp")),
        ("apps", "rustfs", prod_s3_endpoint),
    ):
        if key in (facts.get(section) or {}):
            host, port = getter(facts)
            mapping.setdefault(host, set()).add(port)
    return {host: frozenset(ports) for host, ports in mapping.items()}


def compute_ram_summary(facts: dict[str, Any]) -> dict[str, int]:
    """Single calculation of host, ops00, net pool budget, min/max RAM, and vCPU bounds."""
    cap, machines = facts["capacity"], facts["machines"]
    host_ram, ops_ram = int(cap["host_ram_gb"]), int(cap.get("ops00_ram_gb", 0))
    usable_ram, cluster_vcpu = int(cap["total_ram_gb"]), int(cap.get("cluster_vcpu_limit", 8))
    pool_min = pool_max = max_vcpu = 0
    for spec in machines.values():
        if spec.get("external"):
            continue
        m_max = int(spec.get("ram_gb", 0))
        pool_min += int(spec.get("min_ram_gb", m_max)) if spec.get("balloon") else m_max
        pool_max += m_max
        max_vcpu = max(max_vcpu, int(spec.get("cpu", 0)))
    pool_budget = usable_ram - host_ram - ops_ram
    return {
        "host_ram_gb": host_ram, "ops00_ram_gb": ops_ram, "pool_ram_budget_gb": pool_budget,
        "pool_floor_limit_gb": (pool_budget * 2) // 3, "pool_ceil_limit_gb": (pool_budget * 4) // 3,
        "pool_min_ram_gb": pool_min, "pool_max_ram_gb": pool_max,
        "guest_min_ram_gb": ops_ram + pool_min, "guest_max_ram_gb": ops_ram + pool_max,
        "total_min_ram_gb": host_ram + ops_ram + pool_min,
        "total_max_ram_gb": host_ram + ops_ram + pool_max,
        "usable_ram_gb": usable_ram, "cluster_vcpu_limit": cluster_vcpu, "max_vm_vcpu": max_vcpu,
    }


def compute_disk_summary(facts: dict[str, Any]) -> dict[str, Any]:
    """Single calculation of committed thin-pool disk usage and limit from facts.yaml."""
    cap = facts["capacity"]
    ops_disk = int(cap.get("ops00_disk_gib", 0))
    total_disk = int(cap["host_backup_disk_gib"]) + ops_disk
    for spec in facts["machines"].values():
        if not spec.get("external"):
            total_disk += int(spec.get("disk_gib", 0)) + sum(
                int(extra.get("size_gib", 0)) for extra in spec.get("extra_disks") or ()
            )
    thin_pool = int(cap["thin_pool_gib"])
    max_ratio = float(cap.get("thin_pool_max_ratio", THIN_POOL_DEFAULT_MAX_RATIO))
    return {
        "ops00_disk_gib": ops_disk, "total_disk_gib": total_disk, "thin_pool_gib": thin_pool,
        "thin_pool_max_ratio": max_ratio, "thin_pool_max_pct": int(round(max_ratio * 100)),
        "max_disk_gib": thin_pool * max_ratio,
    }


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
            capture_output=True,
            text=True,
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
            capture_output=True,
            text=True,
        )
        if cat.returncode != 0 or cat.stdout.strip() != "commit":
            return [f"production.json 'iac' commit {pin.iac} not found in git history"]
        target = _ancestry_target_ref(git_root)
        anc = subprocess.run(
            ["git", "-C", str(git_root), "merge-base", "--is-ancestor", pin.iac, target],
            capture_output=True,
            text=True,
        )
        if anc.returncode != 0:
            return [f"production.json 'iac' commit {pin.iac} is not an ancestor of {target}"]
    return []


def record_ir_error(ir: Any, law_id: str, gate: str, msg: str) -> None:
    ir.extraction_errors.setdefault((law_id, gate), []).append(msg)
