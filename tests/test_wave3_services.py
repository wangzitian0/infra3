"""Static contract tests for Wave 3 services, stacks, ubuntu102 OTLP, and staging_reset.sh."""

from __future__ import annotations

import re
from pathlib import Path
from xml.etree import ElementTree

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
    ch_mb = _mem_mb(otlp["services"]["clickhouse"]["mem_limit"])
    assert ch_mb == 3072
    # The server's own cap must fit inside the container, with room for what it does not track.
    conf = (ROOT / "services/otlp/clickhouse-config.xml").read_text(encoding="utf-8")
    server_cap = int(re.search(r"<max_server_memory_usage>(\d+)<", conf).group(1))
    assert server_cap <= ch_mb * 1024 * 1024 * 0.85
    assert _mem_mb(an["services"]["op-ch"]["mem_limit"]) == 2048


def test_wave3_clickhouse_has_no_system_log_section() -> None:
    # The file replaces the image's config.xml, so any *_log section turns that log on.
    root = ElementTree.parse(ROOT / "services/otlp/clickhouse-config.xml").getroot()
    assert [el.tag for el in root if el.tag.endswith("_log")] == []


def test_wave3_clickhouse_leftover_cleanup_names_only_system_log_tables() -> None:
    otlp = yaml.safe_load((ROOT / "services/otlp/compose.yaml").read_text(encoding="utf-8"))
    script = otlp["services"]["init-drop-system-logs"]["entrypoint"][-1]
    names = re.search(r"for t in (.*?); do", script, re.S).group(1).replace("\\\n", " ").split()
    assert sorted(names) == sorted(
        "query_log query_thread_log text_log trace_log metric_log asynchronous_metric_log "
        "session_log part_log processors_profile_log opentelemetry_span_log".split()
    )
    # One client call and one statement: nothing else can be dropped beside those names.
    assert script.count("clickhouse-client") == 1
    assert re.findall(r'--query "([^"]*)"', script) == ["DROP TABLE IF EXISTS system.$$t SYNC"]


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
    assert (
        "image: rustfs/rustfs:1.1.0"
        "@sha256:2b7ab5b97481d4670de29826b09999ec809ad94e1825cec39642023477742620\n"
        in rustfs_txt
    )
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
    assert "docker compose down -v --remove-orphans" in txt
    assert "docker compose up -d --wait" in txt
    assert "sudo find /etc/dokploy/compose -mindepth 2 -maxdepth 2 -type d -name code" in txt
    assert "zero Dokploy staging Compose projects discovered" in txt


def test_ubuntu102_playbook_configures_otlp_heartbeat() -> None:
    pb = (ROOT / "hosts/ubuntu102/playbook.yml").read_text(encoding="utf-8")
    assert "OTEL_EXPORTER_OTLP_ENDPOINT" in pb
    assert "infra3-bot-otlp-heartbeat.timer" in pb
    assert "../common/runtime_guards.yml" in pb


def test_rustfs_mount_guard_subdir_and_no_create_host_path() -> None:
    from lib.engine.priors import load_priors
    from lib.formal.extractors.compose_and_stack import extract_rustfs_and_driver_errors

    compose = yaml.safe_load((ROOT / "services/rustfs/compose.yaml").read_text(encoding="utf-8"))
    s3_img = compose["services"]["s3"]["image"]
    assert "@sha256:" in s3_img
    assert extract_rustfs_and_driver_errors(ROOT, load_priors()) == []
    vols = compose["services"]["s3"]["volumes"]
    data_binds = [v for v in vols if isinstance(v, dict) and v.get("target") == "/data"]
    assert len(data_binds) == 1
    assert data_binds[0]["type"] == "bind"
    assert data_binds[0]["bind"]["create_host_path"] is False

    prod_tf = (ROOT / "stacks/30-apps/production/main.tf").read_text(encoding="utf-8")
    assert 'DATA_PATH = "/srv/rustfs/data"' in prod_tf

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


def test_compose_traefik_routers_declare_explicit_service_labels() -> None:
    rule_re = re.compile(r"^traefik\.http\.routers\.([^.]+)\.rule=")
    service_count = 0
    for cf in sorted((ROOT / "services").glob("*/compose.yaml")):
        data = yaml.safe_load(cf.read_text(encoding="utf-8"))
        for svc_name, svc in (data.get("services") or {}).items():
            labels = svc.get("labels") or []
            if isinstance(labels, dict):
                entries = [f"{k}={v}" for k, v in labels.items()]
            else:
                entries = [str(x) for x in labels]
            routers = [m.group(1) for entry in entries if (m := rule_re.match(entry))]
            for router in routers:
                service_count += 1
                prefix = f"traefik.http.routers.{router}.service="
                assert any(e.startswith(prefix) and len(e) > len(prefix) for e in entries), (
                    f"{cf.relative_to(ROOT)}:{svc_name} router {router!r} missing .service="
                )
    assert service_count >= 6


def test_remote_worker_playbooks_configure_dokploy_and_traefik() -> None:
    worker_path = ROOT / "hosts/common/dokploy_worker.yml"
    assert worker_path.is_file()
    worker_txt = worker_path.read_text(encoding="utf-8")
    assert "groups: docker" in worker_txt
    assert "name: zitian" in worker_txt
    assert "/etc/dokploy" in worker_txt
    assert 'mode: "0750"' in worker_txt
    assert "traefik:v3.8.3@sha256:" in worker_txt
    assert "dokploy-network" in worker_txt
    assert "swarm:" not in worker_txt.lower()
    assert "certresolver" not in worker_txt.lower()

    for host in ("data00", "prod00"):
        pb_txt = (ROOT / "hosts" / host / "playbook.yml").read_text(encoding="utf-8")
        assert "import_tasks: ../common/dokploy_worker.yml" in pb_txt
        assert "name: Restart dokploy-traefik" in pb_txt


def test_platform_vault_agent_network_isolation_and_clickhouse_auth() -> None:
    p20_vars = (ROOT / "stacks/20-platform/variables.tf").read_text(encoding="utf-8")
    p20_main = (ROOT / "stacks/20-platform/main.tf").read_text(encoding="utf-8")
    for forbidden_var in (
        "signoz_jwt_secret",
        "analytics_pg_password",
        "analytics_redis_password",
        "analytics_cookie_secret",
    ):
        assert forbidden_var not in p20_vars
        assert forbidden_var not in p20_main

    for stack, isolated_services in (
        ("otlp", ("zookeeper", "clickhouse")),
        ("analytics", ("op-postgres", "op-redis", "op-ch")),
        ("canary", ("postgres", "redis")),
    ):
        cf = ROOT / "services" / stack / "compose.yaml"
        comp = yaml.safe_load(cf.read_text(encoding="utf-8"))
        assert comp["networks"]["backend"]["internal"] is True
        va = comp["services"]["vault-agent"]
        assert "/tmp:size=4m,mode=1777" in va["tmpfs"]
        assert "umask 077" in "\n".join(va["entrypoint"])
        assert "dokploy-network" not in va["networks"]
        for svc in isolated_services:
            nets = comp["services"][svc]["networks"]
            assert nets == ["backend"], f"{stack}:{svc} must use internal backend network"

    ch_users = (ROOT / "services/otlp/clickhouse-users.xml").read_text(encoding="utf-8")
    op_users = (ROOT / "services/analytics/op-users.xml").read_text(encoding="utf-8")
    assert 'from_env="CLICKHOUSE_PASSWORD"' in ch_users
    assert 'from_env="CLICKHOUSE_PASSWORD"' in op_users

