"""Guards on capacity: the backup disk, the object store, Docker storage, pool RAM and disks.

The bounds come from `formal/pinned/priors.yaml`; the values come from `facts.yaml`, the Compose
files, the host playbooks and `stacks/00-foundation`.
"""

from __future__ import annotations

import re
from functools import cache
from pathlib import Path
from typing import Any

import yaml
from packaging.version import Version

from lib.repo_reading.hcl import load_hcl_file
from lib.repo_reading.inventory import compute_disk_summary, compute_ram_summary
from lib.repo_reading.parsers import extract_hcl_disks, extract_rustfs_image_tags, parse_mem_bytes
from lib.ssot import machines_by_tier

ROOT = Path(__file__).resolve().parents[1]
VM_KIND = '"proxmox_virtual_environment_vm"'
DATABASE_IMAGES = (
    "postgres",
    "pgvector",
    "timescale",
    "clickhouse",
    "redis",
    "valkey",
    "mysql",
    "mariadb",
)


@cache
def facts() -> dict[str, Any]:
    return yaml.safe_load((ROOT / "facts.yaml").read_text(encoding="utf-8"))


@cache
def priors() -> dict[str, Any]:
    return yaml.safe_load((ROOT / "formal/pinned/priors.yaml").read_text(encoding="utf-8"))


def tier(*names: str) -> dict[str, dict[str, Any]]:
    """The machines of these tiers; an empty tier would make its guard pass on nothing."""
    machines = facts()["machines"]
    found: dict[str, dict[str, Any]] = {}
    for name in names:
        members = machines_by_tier(facts(), name)
        assert members, f"facts.yaml has no machine of tier {name}"
        found |= {member: machines[member] for member in members}
    return found


def vm_resources() -> dict[str, dict[str, Any]]:
    found: dict[str, dict[str, Any]] = {}
    for file in sorted((ROOT / "stacks").rglob("*.tf")):
        for block in load_hcl_file(file).get("resource") or ():
            for label, body in (block.get(VM_KIND) or {}).items():
                found[f"{file.relative_to(ROOT)}:{label}"] = body
    assert found, "no VM resource under stacks/"
    return found


def assert_memory_comes_from_the_inventory() -> None:
    """A RAM value in facts.yaml means nothing if the VM code sets memory by itself."""
    local_values: dict[str, Any] = {}
    for block in load_hcl_file(ROOT / "stacks/00-foundation/locals.tf")["locals"]:
        local_values |= block
    specs = str(local_values["vm_specs"])
    assert "ram_mb = machine.ram_gb * 1024," in specs
    assert (
        'floating_mb = lookup(machine, "balloon", false) ? machine.min_ram_gb * 1024 : 0,' in specs
    )
    for name, body in vm_resources().items():
        [memory] = body["memory"]
        assert memory["dedicated"] == "${each.value.ram_mb}", name
        assert memory["floating"] == "${each.value.floating_mb}", name


def assert_fixed_memory(machines: dict[str, dict[str, Any]]) -> None:
    for name, spec in machines.items():
        assert not spec.get("balloon"), f"{name} has a memory balloon"
        assert spec.get("min_ram_gb", spec["ram_gb"]) == spec["ram_gb"], f"{name} can be reclaimed"
    assert_memory_comes_from_the_inventory()


def test_the_backup_disk_holds_the_staged_dumps() -> None:
    footprint = priors()["measured_baselines"]["backup_staging_footprint"]
    needed = (
        footprint["estimated_full_dump_gib"] * footprint["local_staged_copies"]
        + footprint["scratch_headroom_gib"]
    )
    assert facts()["capacity"]["host_backup_disk_gib"] >= needed > 0


def config_texts(*tops: str) -> dict[str, str]:
    """The configuration files under these directories, without comment lines."""
    suffixes = {".yml", ".yaml", ".json", ".toml", ".sh"}
    return {
        str(file.relative_to(ROOT)): "\n".join(
            line
            for line in file.read_text(encoding="utf-8").splitlines()
            if not line.lstrip().startswith("#")
        )
        for top in tops
        for file in sorted((ROOT / top).rglob("*"))
        if file.is_file() and file.suffix in suffixes
    }


def test_the_object_store_release_survives_a_full_disk() -> None:
    bounds = priors()["component_capabilities"]["rustfs_strict_full_disk_safety"]
    low, high = Version(bounds["min_version"]), Version(bounds["max_version_exclusive"])
    tags = [
        (name, tag)
        for name, text in config_texts("services", "hosts").items()
        for tag in extract_rustfs_image_tags(text)
    ]
    assert tags, "no RustFS image found"
    outside = [(name, tag) for name, tag in tags if not low <= Version(tag.lstrip("v")) < high]
    assert not outside, outside


def test_docker_uses_no_storage_driver_with_the_known_hazard() -> None:
    capability = priors()["component_capabilities"]["docker_overlay2_cgroupv2_xfs"]
    declared = re.compile(
        r"""(?:storage[-_]driver["']?\s*[:=]\s*|--storage-driver(?:=|\s+))["']?([\w.-]+)"""
    )
    drivers = [
        (name, match.group(1))
        for name, text in config_texts("services", "hosts", "scripts").items()
        for match in declared.finditer(text)
    ]
    assert drivers, "no Docker storage driver is declared"
    wrong = [(name, driver) for name, driver in drivers if driver != capability["required_driver"]]
    assert not wrong, wrong


def test_the_gateway_memory_is_never_reclaimed() -> None:
    assert_fixed_memory(tier("net_gateway"))


def test_the_gateway_uses_no_swap() -> None:
    for name, spec in tier("net_gateway").items():
        assert spec.get("swap_gib", 0) == 0, name


def test_the_stateful_and_control_vms_keep_their_memory() -> None:
    assert_fixed_memory(tier("shared_data", "prod_app", "deploy_ctrl"))


def test_the_pool_has_ram_to_give_to_vms() -> None:
    assert compute_ram_summary(facts())["pool_ram_budget_gb"] > 0


def test_the_ram_floors_stay_within_two_thirds_of_the_budget() -> None:
    ram = compute_ram_summary(facts())
    assert 0 < ram["pool_min_ram_gb"] * 3 <= ram["pool_ram_budget_gb"] * 2, ram


def test_the_ram_ceilings_stay_within_four_thirds_of_the_budget() -> None:
    ram = compute_ram_summary(facts())
    assert 0 < ram["pool_max_ram_gb"] * 3 <= ram["pool_ram_budget_gb"] * 4, ram


def test_the_allocated_disks_fit_the_thin_pool() -> None:
    disk = compute_disk_summary(facts())
    pve = priors()["vendor_and_platform_priors"]["proxmox_memory_and_lvm_thin"]
    limit = min(pve["thin_pool_max_pct"], disk["thin_pool_max_pct"])
    assert 0 < disk["total_disk_gib"] * 100 <= disk["thin_pool_gib"] * limit, disk


def test_every_vm_disk_returns_freed_space() -> None:
    for name, body in vm_resources().items():
        disks = extract_hcl_disks(body)
        assert disks, name
        kept = [d.get("interface") for d in disks if str(d.get("discard")).strip('"') != "on"]
        assert not kept, (name, kept)


def test_no_database_container_can_swap() -> None:
    databases, wrong = 0, []
    for file in sorted((ROOT / "services").rglob("compose.y*ml")):
        services = yaml.safe_load(file.read_text(encoding="utf-8")).get("services") or {}
        for name, service in services.items():
            if not any(kind in str(service.get("image", "")).lower() for kind in DATABASE_IMAGES):
                continue
            databases += 1
            memory = parse_mem_bytes(service.get("mem_limit"))
            if memory is None or parse_mem_bytes(service.get("memswap_limit")) != memory:
                wrong.append(f"{file.relative_to(ROOT)}:{name}")
    assert databases, "no database container found"
    assert not wrong, wrong
