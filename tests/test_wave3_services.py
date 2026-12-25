"""Static contract tests for Wave 3 services, stacks, ubuntu102 OTLP, and staging_reset.sh."""

from __future__ import annotations

import re
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
_DB_IMAGE_TOKENS = (
    "postgres",
    "pgvector",
    "timescale",
    "clickhouse",
    "redis",
    "valkey",
    "mysql",
    "mariadb",
)


def _mem_mb(raw: str | None) -> int:
    assert isinstance(raw, str), f"expected memory string, got {raw!r}"
    s = raw.strip().lower()
    if s.endswith("g"):
        return int(s[:-1]) * 1024
    if s.endswith("m"):
        return int(s[:-1])
    raise AssertionError(f"unsupported memory unit: {raw!r}")


def test_wave3_service_composes_db_swap_and_clickhouse_caps() -> None:
    expected = ("otlp", "analytics", "rustfs", "canary")
    for name in expected:
        cf = ROOT / "services" / name / "compose.yaml"
        assert cf.is_file(), f"missing {cf}"
        data = yaml.safe_load(cf.read_text(encoding="utf-8"))
        for svc_name, svc in (data.get("services") or {}).items():
            img = str(svc.get("image") or "").lower()
            if any(tok in img for tok in _DB_IMAGE_TOKENS):
                assert svc.get("mem_limit"), f"{name}:{svc_name} missing mem_limit"
                assert svc.get("memswap_limit") == svc.get("mem_limit"), (
                    f"{name}:{svc_name} must lock memswap_limit == mem_limit"
                )
    otlp = yaml.safe_load((ROOT / "services/otlp/compose.yaml").read_text(encoding="utf-8"))
    an = yaml.safe_load((ROOT / "services/analytics/compose.yaml").read_text(encoding="utf-8"))
    assert _mem_mb(otlp["services"]["clickhouse"]["mem_limit"]) == 3584
    assert _mem_mb(an["services"]["op-ch"]["mem_limit"]) == 3584


def test_wave3_no_certresolver_no_authentik_no_hardcoded_ips() -> None:
    ip_re = re.compile(r"\b(?:10\.73\.\d+\.\d+|192\.168\.\d+\.\d+|100\.\d+\.\d+\.\d+)\b")
    for sub in (
        "services",
        "stacks/20-platform",
        "stacks/30-apps",
    ):
        for p in sorted((ROOT / sub).rglob("*")):
            if not p.is_file() or p.suffix not in {".yaml", ".yml", ".xml", ".tf"}:
                continue
            txt = p.read_text(encoding="utf-8")
            assert "authentik" not in txt.lower(), f"authentik leaked in {p}"
            assert "certresolver" not in txt.lower(), f"certresolver leaked in {p}"
            assert not ip_re.search(txt), f"hardcoded IP in {p}"


def test_wave3_rustfs_semver_and_stacks_split_state() -> None:
    rustfs_txt = (ROOT / "services/rustfs/compose.yaml").read_text(encoding="utf-8")
    assert "image: rustfs/rustfs:1.1.0\n" in rustfs_txt
    rustfs = yaml.safe_load(rustfs_txt)
    assert "entrypoint" in rustfs["services"]["s3"]
    assert "command" not in rustfs["services"]["s3"]
    p20 = (ROOT / "stacks/20-platform/backend.tf").read_text(encoding="utf-8")
    p30_s = (ROOT / "stacks/30-apps/staging/backend.tf").read_text(encoding="utf-8")
    p30_p = (ROOT / "stacks/30-apps/production/backend.tf").read_text(encoding="utf-8")
    assert 'bucket                      = "infra3-state-prod"' in p20
    assert 'key                         = "stacks/20-platform/terraform.tfstate"' in p20
    assert 'bucket                      = "infra3-state-nonprod"' in p30_s
    assert 'key                         = "stacks/30-apps/staging/terraform.tfstate"' in p30_s
    assert 'bucket                      = "infra3-state-prod"' in p30_p
    assert 'key                         = "stacks/30-apps/production/terraform.tfstate"' in p30_p


def test_staging_reset_script_guards_ubuntu100_and_180s_sla() -> None:
    rs = ROOT / "scripts/staging_reset.sh"
    assert rs.is_file()
    txt = rs.read_text(encoding="utf-8")
    assert "RESET_SLA_SECONDS=180" in txt
    assert '"$(hostname -s)" != "ubuntu100"' in txt
    assert "com.docker.compose.service=s3-init" in txt
    assert "pg_isready" in txt
    assert "ensure_bucket" in txt


def test_ubuntu102_playbook_configures_otlp_heartbeat() -> None:
    pb = (ROOT / "hosts/ubuntu102/playbook.yml").read_text(encoding="utf-8")
    assert "OTEL_EXPORTER_OTLP_ENDPOINT" in pb
    assert "infra3-bot-otlp-heartbeat.timer" in pb


def test_rustfs_mount_guard_subdir_and_no_create_host_path() -> None:
    compose = yaml.safe_load((ROOT / "services/rustfs/compose.yaml").read_text(encoding="utf-8"))
    vols = compose["services"]["s3"]["volumes"]
    data_binds = [v for v in vols if isinstance(v, dict) and v.get("target") == "/data"]
    assert len(data_binds) == 1
    assert data_binds[0]["type"] == "bind"
    assert data_binds[0]["bind"]["create_host_path"] is False

    prod_tf = (ROOT / "stacks/30-apps/production/main.tf").read_text(encoding="utf-8")
    assert 'DATA_PATH             = "/srv/rustfs/data"' in prod_tf

    pb_text = (ROOT / "hosts/data00/playbook.yml").read_text(encoding="utf-8")
    assert "RequiresMountsFor" not in pb_text
    assert "Requires=srv-rustfs.mount" not in pb_text
    assert "After=srv-rustfs.mount" in pb_text
    assert "findmnt -rn -M /srv/rustfs" in pb_text
    assert pb_text.index("findmnt -rn -M /srv/rustfs") < pb_text.index("path: /srv/rustfs/data")
    # Bare mount point stays owned by root.
    plays = yaml.safe_load(pb_text)
    tasks = plays[0]["tasks"]
    bare_dir = [
        t for t in tasks if (t.get("ansible.builtin.file") or {}).get("path") == "/srv/rustfs"
    ]
    assert len(bare_dir) == 1
    assert bare_dir[0]["ansible.builtin.file"]["owner"] == "root"
