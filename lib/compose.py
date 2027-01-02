"""Deterministic generator for app compose files from services/<app>/app.yaml and facts.yaml.

Reads the app declaration (services/<app>/app.yaml) plus inventory facts (stores and bucket in
facts.yaml) and renders services/<app>/compose.yaml so adding an app never copies the vault-agent,
store, bucket, hardening, or network boilerplate (#453).
"""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path
from typing import Any

import yaml

from lib.ssot import FACTS_PATH, REPO_ROOT, load_facts

__all__ = [
    "generate_all",
    "main",
    "render_app_compose",
    "resolve_app_settings",
]

_IDENTITY_KEYS = frozenset(
    {
        "PORT",
        "ENVIRONMENT",
        "SERVICE_VERSION",
        "GIT_COMMIT_SHA",
        "IMAGE_DIGEST",
        "CONFIGURATION_SHA256",
        "RELEASE_ID",
        "INFRA_SERVICE_ID",
    }
)
_DEFAULT_EXPR_RE = re.compile(r"^\$\{[A-Z0-9_]+:-(.*)\}$")
_REQUIRED_DOMAIN_RE = re.compile(r"^\$\{PUBLIC_DOMAIN(?::\?[^}]*)?\}$")

OPENBAO_IMAGE = (
    "openbao/openbao:2.7.4@sha256:6e7c059d654591ae0bc342e9d86d7f8e8c63ecc3353d1b7ea9087da302969908"
)
POSTGRES_IMAGE = (
    "postgres:16-alpine@sha256:e7642ac3e515e24afb33f63eb6a21f3326e4c0ae6110129f5ef206ee48502c93"
)
REDIS_IMAGE = (
    "redis:7-alpine@sha256:7f7d30b7fdd09467bac58198a1f166dd69789d348d4fe859cccb20e0cf287fbe"
)
PREFECT_IMAGE = (
    "prefecthq/prefect:3.9.9-python3.12"
    "@sha256:cb6874b745d3c61b0bcfd6a1d65c6bf7bd1427aaceea203625ce5923ce8a61f8"
)
APP_USER = "65532:65532"
# What a release asks of the new image while the old one still serves: the command that
# modules/stack gives Dokploy runs this before `up`, which is what stops the old containers.
# A one-shot service that the app depends on would be too late: `up` replaces every changed
# container first and waits for dependencies after.
RELEASE_CHECK = "release-check"
_SETTINGS_CHECK = "python -m infra2_sdk.config assert /app/env.manifest.json --deployed"
# `check-schema` also refuses a harmless newer column when the database is ahead of the image, which
# is every rollback. For a revision that the image does not know, `start-schema` is the judge: it
# only compares then. The read-only setting keeps it from migrating whatever the reason was.
_SCHEMA_CHECK = (
    "if python -m alembic -c /app/alembic.ini current; "
    "then python -m infra2_sdk.delivery check-schema --manifest /app/runtime-hooks.manifest.json; "
    "else PGOPTIONS='-c default_transaction_read_only=on' "
    "python -m infra2_sdk.delivery start-schema --manifest /app/runtime-hooks.manifest.json; fi"
)
# Prefect gives a running job 30 seconds to finish; Compose alone gives the container 10.
STOP_GRACE = "    stop_grace_period: 45s"
# The paths of infra2_sdk.auth that take a password or send a mail, under any prefix.
SIGN_IN = "Method(`POST`) && PathRegexp(`/(login|register|forgot-password|reset-password)/?$$`)"

_SECRETS_CTMPL_PRINTF = (
    "printf '{{- with secret \"kv/data/%s\" -}}\\n{{- range $$k, $$v := .Data.data }}\\n"
    "export {{ $$k }}='\\''{{ printf \"%%v\" $$v | replaceAll \"'\\''\" "
    "\"'\\''\\\"'\\''\\\"'\\''\" }}'\\''\\n{{- end }}\\n{{- end }}\\n' "
    '"$$SECRET_PATH" > /tmp/secrets.ctmpl'
)

_VAULT_AGENT_ENTRYPOINT = (
    """\
umask 077
rm -f /secrets/app.env /tmp/.token /tmp/role_id /tmp/secret_id 2>/dev/null || true
if [ -z "$$VAULT_ROLE_ID" ] || [ -z "$$VAULT_SECRET_ID" ] || [ -z "$$VAULT_ADDR" ]; then
  echo "VAULT_ADDR, VAULT_ROLE_ID, and VAULT_SECRET_ID are required"
  exit 1
fi
printf '%s' "$$VAULT_ROLE_ID" > /tmp/role_id
printf '%s' "$$VAULT_SECRET_ID" > /tmp/secret_id
cat > /tmp/vault-agent.hcl <<'HCL'
auto_auth {
  method "approle" {
    mount_path = "auth/approle"
    config = {
      role_id_file_path = "/tmp/role_id"
      secret_id_file_path = "/tmp/secret_id"
      remove_secret_id_file_after_reading = false
    }
  }
  sink "file" {
    config = { path = "/tmp/.token" }
  }
}
template {
  source = "/tmp/secrets.ctmpl"
  destination = "/secrets/app.env"
  perms = 0444
}
HCL
"""
    + _SECRETS_CTMPL_PRINTF
    + "\nexec bao agent -config=/tmp/vault-agent.hcl"
)

_S3_INIT_SCRIPT = """\
. /secrets/app.env
for _ in $$(seq 1 20); do
  python -c "from infra2_sdk.storage import S3; S3.from_env().ensure_bucket()" && exit 0
  sleep 2
done
exit 1"""


def _yaml_quote(value: Any) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (int, float)):
        return str(value)
    s = str(value)
    escaped = s.replace("\\", "\\\\").replace('"', '\\"')
    return f'"{escaped}"'


def _block_lines(indent: str, text: str) -> list[str]:
    return [f"{indent}{line}" if line else "" for line in text.splitlines()]


def _emit_mapping(lines: list[str], indent: str, data: dict[str, Any]) -> None:
    for key, val in data.items():
        lines.append(f"{indent}{key}: {_yaml_quote(val)}")


def _emit_resources(lines: list[str], indent: str, resources: dict[str, Any]) -> None:
    for key in ("mem_limit", "memswap_limit", "cpus", "cpu_shares"):
        if key in resources:
            lines.append(f"{indent}{key}: {_yaml_quote(resources[key])}")


def _emit_depends_on(lines: list[str], indent: str, deps: dict[str, str]) -> None:
    if not deps:
        return
    lines.append(f"{indent}depends_on:")
    for name, condition in deps.items():
        lines.append(f"{indent}  {name}:")
        lines.append(f"{indent}    condition: {condition}")


def _emit_list(lines: list[str], indent: str, key: str, items: list[str]) -> None:
    if not items:
        return
    lines.append(f"{indent}{key}:")
    for item in items:
        lines.append(f"{indent}  - {item}")


def _vault_agent_lines() -> list[str]:
    lines = [
        "  vault-agent:",
        "    init: true",
        f"    image: {OPENBAO_IMAGE}",
        '    container_name: "${VAULT_AGENT_CONTAINER:?VAULT_AGENT_CONTAINER is required}"',
        "    restart: always",
        "    mem_limit: 128m",
        "    entrypoint:",
        "      - sh",
        "      - -c",
        "      - |",
        *_block_lines("        ", _VAULT_AGENT_ENTRYPOINT),
        "    environment:",
        '      VAULT_ADDR: "${VAULT_ADDR:?VAULT_ADDR is required}"',
        '      VAULT_ROLE_ID: "${VAULT_ROLE_ID:-}"',
        '      VAULT_SECRET_ID: "${VAULT_SECRET_ID:-}"',
        '      SECRET_PATH: "${SECRET_PATH:?SECRET_PATH is required}"',
        "    tmpfs:",
        "      - /tmp:size=4m,mode=1777",
        "    volumes:",
        "      - secrets:/secrets",
        "    networks:",
        "      - egress",
        "    healthcheck:",
        '      test: ["CMD-SHELL", "test -s /secrets/app.env && test -s /tmp/.token || exit 1"]',
        "      interval: 30s",
        "      timeout: 5s",
        "      retries: 5",
        "      start_period: 15s",
    ]
    return lines


def _postgres_lines(db_name: str) -> list[str]:
    return [
        "  postgres:",
        f"    image: {POSTGRES_IMAGE}",
        '    container_name: "${POSTGRES_CONTAINER:?POSTGRES_CONTAINER is required}"',
        "    restart: unless-stopped",
        "    mem_limit: 512m",
        "    memswap_limit: 512m",
        "    cpus: 0.5",
        "    depends_on:",
        "      vault-agent:",
        "        condition: service_healthy",
        "    entrypoint:",
        "      - sh",
        "      - -c",
        "      - |",
        "        . /secrets/app.env",
        f'        export POSTGRES_USER="$${{POSTGRES_USER:-{db_name}}}"',
        f'        export POSTGRES_DB="$${{POSTGRES_DB:-{db_name}}}"',
        "        exec docker-entrypoint.sh postgres",
        "    volumes:",
        '      - "${DATA_ROOT:?DATA_ROOT is required}/postgres:/var/lib/postgresql/data"',
        "      - secrets:/secrets:ro",
        "    networks:",
        "      - backend",
        "    healthcheck:",
        (
            '      test: ["CMD-SHELL", '
            f'"pg_isready -U $${{POSTGRES_USER:-{db_name}}} -d $${{POSTGRES_DB:-{db_name}}}"]'
        ),
        "      interval: 10s",
        "      timeout: 5s",
        "      retries: 10",
    ]


def _redis_lines() -> list[str]:
    return [
        "  redis:",
        f"    image: {REDIS_IMAGE}",
        '    container_name: "${REDIS_CONTAINER:?REDIS_CONTAINER is required}"',
        "    restart: unless-stopped",
        "    mem_limit: 128m",
        "    memswap_limit: 128m",
        "    cpus: 0.25",
        "    depends_on:",
        "      vault-agent:",
        "        condition: service_healthy",
        "    entrypoint:",
        "      - sh",
        "      - -c",
        "      - |",
        "        . /secrets/app.env",
        '        exec redis-server --requirepass "$${REDIS_PASSWORD}"',
        "    volumes:",
        '      - "${DATA_ROOT:?DATA_ROOT is required}/redis:/data"',
        "      - secrets:/secrets:ro",
        "    networks:",
        "      - backend",
        "    healthcheck:",
        (
            '      test: ["CMD-SHELL", ". /secrets/app.env && '
            'redis-cli -a \\"$${REDIS_PASSWORD}\\" --no-auth-warning ping | grep -q PONG"]'
        ),
        "      interval: 10s",
        "      timeout: 5s",
        "      retries: 10",
    ]


def _prefect_lines() -> list[str]:
    return [
        "  prefect:",
        f"    image: {PREFECT_IMAGE}",
        '    container_name: "${APP_CONTAINER:?APP_CONTAINER is required}-prefect"',
        "    cap_drop:",
        "      - ALL",
        "    security_opt:",
        "      - no-new-privileges:true",
        "    restart: unless-stopped",
        "    mem_limit: 512m",
        "    memswap_limit: 512m",
        "    cpus: 0.5",
        '    command: ["prefect", "server", "start", "--host", "0.0.0.0"]',
        "    environment:",
        "      PREFECT_HOME: /data",
        '      PREFECT_SERVER_ANALYTICS_ENABLED: "false"',
        # A job slot is a file under PREFECT_HOME, so a restart of the server does not free it.
        "      PREFECT_SERVER_CONCURRENCY_LEASE_STORAGE: "
        "prefect.server.concurrency.lease_storage.filesystem",
        '      PREFECT_SERVER_SERVICES_DB_VACUUM_ENABLED: "events,flow_runs"',
        '      PREFECT_SERVER_SERVICES_DB_VACUUM_RETENTION_PERIOD: "3 days"',
        "    volumes:",
        '      - "${DATA_ROOT:?DATA_ROOT is required}/prefect:/data"',
        "    networks:",
        "      - backend",
        "    healthcheck:",
        (
            '      test: ["CMD-SHELL", "python -c \\"import urllib.request; '
            "urllib.request.urlopen('http://127.0.0.1:4200/api/health', timeout=5).read()\\\""
            '"]'
        ),
        "      interval: 10s",
        "      timeout: 10s",
        "      retries: 30",
        "      start_period: 30s",
    ]


def _s3_init_lines(image_ref: str) -> list[str]:
    return [
        "  s3-init:",
        f"    image: {image_ref}",
        '    restart: "no"',
        "    depends_on:",
        "      vault-agent:",
        "        condition: service_healthy",
        "    environment:",
        '      S3_ENDPOINT: "${S3_ENDPOINT:?S3_ENDPOINT is required}"',
        '      S3_BUCKET: "${S3_BUCKET:?S3_BUCKET is required}"',
        "    command:",
        "      - sh",
        "      - -c",
        "      - |",
        *_block_lines("        ", _S3_INIT_SCRIPT),
        "    volumes:",
        "      - secrets:/secrets:ro",
        "    networks:",
        "      - egress",
    ]


def _release_check_lines(
    image_ref: str, environment_ref: str, resources: dict[str, Any], database: str | None
) -> list[str]:
    """The one-shot check of the settings, then of the schema. Its profile keeps it out of `up`."""
    checks = [". /secrets/app.env", _SETTINGS_CHECK, *([_SCHEMA_CHECK] if database else [])]
    lines = [
        f"  {RELEASE_CHECK}:",
        f"    image: {image_ref}",
        "    pull_policy: always",
        f"    profiles: [{RELEASE_CHECK}]",
        f'    user: "{APP_USER}"',
        "    cap_drop:",
        "      - ALL",
        "    security_opt:",
        "      - no-new-privileges:true",
        '    restart: "no"',
    ]
    _emit_resources(lines, "    ", resources)
    _emit_depends_on(lines, "    ", {database or "vault-agent": "service_healthy"})
    lines.extend(
        [
            "    command:",
            "      - sh",
            "      - -c",
            f"      - {_yaml_quote(' && '.join(checks))}",
            f"    environment: {environment_ref}",
        ]
    )
    _emit_list(lines, "    ", "volumes", ["secrets:/secrets:ro"])
    _emit_list(lines, "    ", "networks", ["backend" if database else "egress"])
    return lines


def _router_lines(router: str, port: int) -> list[str]:
    """The labels that route a host to its app, limit sign-in for each address, and drop the
    addresses that a visitor sent.

    Cloudflare adds the true address at the end of X-Forwarded-For. With an entry before it, the
    visitor sent one: that request goes on with no address, and the app counts it as the gateway's.
    The longer rule wins, so each request meets one router.
    """
    host = "Host(`${PUBLIC_DOMAIN}`)"
    sent = "HeaderRegexp(`X-Forwarded-For`, `,`)"
    clean, limit, unsent = (f"{router}-{name}" for name in ("clean", "sign-in", "unsent"))
    routes = {
        router: ([host], [clean]),
        f"{router}-sign-in": ([host, SIGN_IN], [clean, limit]),
        f"{router}-sent": ([host, sent], [clean, unsent]),
        f"{router}-sign-in-sent": ([host, SIGN_IN, sent], [clean, limit, unsent]),
    }
    labels = ["traefik.enable=true"]
    for name, (rule, middlewares) in routes.items():
        prefix = f"traefik.http.routers.{name}"
        labels += [
            f"{prefix}.rule={' && '.join(rule)}",
            f"{prefix}.entrypoints=websecure",
            f"{prefix}.tls=true",
            f"{prefix}.service={router}",
            f"{prefix}.middlewares={','.join(middlewares)}",
        ]
    headers = "headers.customrequestheaders"
    middleware = "traefik.http.middlewares"
    labels += [
        f"{middleware}.{clean}.{headers}.{name}="
        for name in ("X-Real-Ip", "True-Client-Ip", "Forwarded", "X-Forwarded-Host")
    ]
    labels += [
        f"{middleware}.{unsent}.{headers}.X-Forwarded-For=",
        f"{middleware}.{limit}.ratelimit.average=30",
        f"{middleware}.{limit}.ratelimit.period=1m",
        f"{middleware}.{limit}.ratelimit.burst=60",
        f"{middleware}.{limit}.ratelimit.sourcecriterion.ipstrategy.depth=1",
        f"{middleware}.{limit}.ratelimit.sourcecriterion.ipstrategy.ipv6subnet=64",
        f"traefik.http.services.{router}.loadbalancer.server.port={port}",
    ]
    return [f'      - "{label}"' for label in labels]


def render_app_compose(
    app_name: str, app_spec: dict[str, Any], facts_app: dict[str, Any]
) -> str:
    """Render a deterministic docker-compose file for one application."""
    image = str(app_spec["image"]).strip()
    if not image:
        raise ValueError(f"{app_name}: app.yaml requires non-empty image")
    port = int(app_spec.get("port", 8000))
    stores = set(facts_app.get("stores") or ())
    has_postgres = "postgres" in stores
    has_redis = "redis" in stores
    has_bucket = bool(facts_app.get("bucket"))
    has_prefect = bool(app_spec.get("prefect"))
    uses_backend = has_postgres or has_redis or has_prefect
    db_name = str(app_spec.get("postgres_db") or app_name.replace("-", "_"))
    anchor = f"{app_name}_image"
    image_ref = f"&{anchor} {image}" if has_bucket else image
    app_image_ref = f"*{anchor}" if has_bucket else image
    processes: dict[str, dict[str, Any]] = dict(app_spec.get("processes") or {})
    default_otel_name = str(
        (app_spec.get("environment") or {}).get("OTEL_SERVICE_NAME")
        or f"${{OTEL_SERVICE_NAME:-infra3-{app_name}}}"
    )

    sections: list[list[str]] = [["services:"], _vault_agent_lines()]
    if has_postgres:
        sections.append(_postgres_lines(db_name))
    if has_redis:
        sections.append(_redis_lines())
    if has_prefect:
        sections.append(_prefect_lines())
    if has_bucket:
        sections.append(_s3_init_lines(image_ref))

    app_deps: dict[str, str] = {}
    if has_postgres:
        app_deps["postgres"] = "service_healthy"
    if has_redis:
        app_deps["redis"] = "service_healthy"
    if has_bucket:
        app_deps["s3-init"] = "service_completed_successfully"
    if not app_deps:
        app_deps["vault-agent"] = "service_healthy"

    app_env: dict[str, Any] = {
        "PORT": f"${{PORT:-{port}}}",
        "ENVIRONMENT": "${ENVIRONMENT:?ENVIRONMENT is required}",
        "SERVICE_VERSION": "${SERVICE_VERSION:?SERVICE_VERSION is required}",
        "IMAGE_DIGEST": "${IMAGE_DIGEST:-}",
        "CONFIGURATION_SHA256": "${CONFIGURATION_SHA256:-}",
        "RELEASE_ID": "${RELEASE_ID:-}",
        "INFRA_SERVICE_ID": "${INFRA_SERVICE_ID:?INFRA_SERVICE_ID is required}",
        "FORWARDED_ALLOW_IPS": "${FORWARDED_ALLOW_IPS:-127.0.0.1,::1}",
    }
    if has_bucket:
        app_env["S3_ENDPOINT"] = "${S3_ENDPOINT:?S3_ENDPOINT is required}"
        app_env["S3_BUCKET"] = "${S3_BUCKET:?S3_BUCKET is required}"
        app_env["S3_REGION"] = "${S3_REGION:-us-east-1}"
        app_env["S3_PUBLIC_ENDPOINT"] = "${S3_PUBLIC_ENDPOINT:-}"
    app_extra_env = dict(app_spec.get("environment") or {})
    for key in ("LLM_BASE_URL", "LLM_PROVIDER", "LLM_SMALL_MODEL"):
        if key in app_extra_env:
            app_env[key] = app_extra_env.pop(key)
    app_env["OTEL_EXPORTER_OTLP_ENDPOINT"] = (
        "${OTEL_EXPORTER_OTLP_ENDPOINT:?OTEL_EXPORTER_OTLP_ENDPOINT is required}"
    )
    app_env["OTEL_SERVICE_NAME"] = app_extra_env.pop("OTEL_SERVICE_NAME", default_otel_name)
    app_env["OPENPANEL_API_URL"] = "${OPENPANEL_API_URL:-}"
    app_env["OPENPANEL_CLIENT_ID"] = "${OPENPANEL_CLIENT_ID:-}"
    app_env["OPENPANEL_SCRIPT_URL"] = "${OPENPANEL_SCRIPT_URL:-}"
    app_env["NEXT_PUBLIC_OTEL_EXPORTER_OTLP_ENDPOINT"] = (
        "${NEXT_PUBLIC_OTEL_EXPORTER_OTLP_ENDPOINT:-}"
    )
    app_env.update(app_extra_env)
    if has_prefect:
        app_env.setdefault("PREFECT_API_URL", "http://prefect:4200/api")
        app_env.setdefault("JOBS_QUEUE", f"{app_name}-${{ENVIRONMENT}}")

    app_command = str(app_spec.get("command") or "exec python /app/app.py").strip()
    app_networks = (["backend"] if uses_backend else []) + ["egress", "dokploy-network"]
    router = f"{app_name}-${{ENVIRONMENT}}"
    app_lines = [
        "  app:",
        f"    image: {app_image_ref}",
        "    pull_policy: always",
        '    container_name: "${APP_CONTAINER:?APP_CONTAINER is required}"',
        f'    user: "{APP_USER}"',
        "    cap_drop:",
        "      - ALL",
        "    security_opt:",
        "      - no-new-privileges:true",
        "    restart: unless-stopped",
        STOP_GRACE,
    ]
    _emit_resources(app_lines, "    ", dict(app_spec.get("resources") or {}))
    _emit_depends_on(app_lines, "    ", app_deps)
    app_lines.extend(
        [
            "    command:",
            "      - sh",
            "      - -c",
            f"      - {_yaml_quote(f'. /secrets/app.env && {app_command}')}",
            f"    environment: &{app_name}_environment",
        ]
    )
    _emit_mapping(app_lines, "      ", app_env)
    _emit_list(app_lines, "    ", "volumes", ["secrets:/secrets:ro"])
    _emit_list(app_lines, "    ", "networks", app_networks)
    app_lines.extend(
        [
            "    healthcheck:",
            (
                '      test: ["CMD-SHELL", "python -c \\"import urllib.request; '
                f"urllib.request.urlopen('http://127.0.0.1:{port}/health', timeout=5).read()\\\""
                '"]'
            ),
            "      interval: 30s",
            "      timeout: 10s",
            "      retries: 5",
            "      start_period: 45s",
            "    labels:",
            *_router_lines(router, port),
        ]
    )
    sections.append(app_lines)
    sections.append(
        _release_check_lines(
            app_image_ref,
            f"*{app_name}_environment",
            dict(app_spec.get("resources") or {}),
            "postgres" if has_postgres else None,
        )
    )

    for proc_name, proc in processes.items():
        proc_deps = {dep: "service_healthy" for dep in (proc.get("depends_on") or ["app"])}
        proc_env: dict[str, Any] = {
            "ENVIRONMENT": "${ENVIRONMENT:?ENVIRONMENT is required}",
            "SERVICE_VERSION": "${SERVICE_VERSION:?SERVICE_VERSION is required}",
            "INFRA_SERVICE_ID": "${INFRA_SERVICE_ID:?INFRA_SERVICE_ID is required}",
            "OTEL_EXPORTER_OTLP_ENDPOINT": (
                "${OTEL_EXPORTER_OTLP_ENDPOINT:?OTEL_EXPORTER_OTLP_ENDPOINT is required}"
            ),
            "OTEL_SERVICE_NAME": default_otel_name,
        }
        # The secret file holds one name for the whole app, so a process adds its own part after it.
        otel_suffix = proc.get("otel_suffix", f"-{proc_name}")
        prefix_exports = [
            f'export OTEL_SERVICE_NAME="$${{OTEL_SERVICE_NAME:-infra3-{app_name}}}{otel_suffix}"'
        ]
        proc_env.update(dict(proc.get("environment") or {}))
        if has_prefect and "prefect" in proc_deps:
            proc_env.setdefault("PREFECT_API_URL", "http://prefect:4200/api")
            proc_env.setdefault("JOBS_QUEUE", f"{app_name}-${{ENVIRONMENT}}")
            proc_env.setdefault("PREFECT_RUNNER_POLL_FREQUENCY", "2")
        proc_lines = [
            f"  {proc_name}:",
            f"    image: {app_image_ref}",
            "    pull_policy: always",
            f'    container_name: "${{APP_CONTAINER:?APP_CONTAINER is required}}-{proc_name}"',
            f'    user: "{APP_USER}"',
            "    cap_drop:",
            "      - ALL",
            "    security_opt:",
            "      - no-new-privileges:true",
            "    restart: unless-stopped",
            STOP_GRACE,
        ]
        _emit_resources(proc_lines, "    ", dict(proc.get("resources") or {}))
        _emit_depends_on(proc_lines, "    ", proc_deps)
        proc_cmd = str(proc["command"]).strip()
        joined_cmd = " && ".join([". /secrets/app.env", *prefix_exports, proc_cmd])
        proc_lines.extend(
            [
                "    command:",
                "      - sh",
                "      - -c",
                f"      - {_yaml_quote(joined_cmd)}",
                "    environment:",
            ]
        )
        _emit_mapping(proc_lines, "      ", proc_env)
        _emit_list(proc_lines, "    ", "volumes", ["secrets:/secrets:ro"])
        _emit_list(proc_lines, "    ", "networks", list(proc.get("networks") or ["egress"]))
        if proc.get("healthcheck"):
            check = str(proc["healthcheck"]).removeprefix(". /secrets/app.env && ")
            check = " && ".join([". /secrets/app.env", *prefix_exports, check])
            proc_lines.extend(
                [
                    "    healthcheck:",
                    f'      test: ["CMD-SHELL", {_yaml_quote(check)}]',
                    "      interval: 10s",
                    "      timeout: 30s",
                    "      retries: 30",
                    "      start_period: 30s",
                ]
            )
        sections.append(proc_lines)

    sections.append(
        [
            "volumes:",
            "  secrets:",
            "    driver_opts:",
            "      type: tmpfs",
            "      device: tmpfs",
            '      o: "size=10m,mode=1777"',
        ]
    )
    net_lines = ["networks:"]
    if uses_backend:
        net_lines.extend(["  backend:", "    internal: true"])
    net_lines.extend(["  egress: {}", "  dokploy-network:", "    external: true"])
    sections.append(net_lines)

    header = sections[0]
    body = sections[1:]
    return "\n".join(header) + "\n" + "\n\n".join("\n".join(sec) for sec in body) + "\n"


def resolve_app_settings(
    app: str,
    env: str,
    facts: dict[str, Any],
    names_doc: dict[str, Any],
    app_spec: dict[str, Any] | None = None,
    *,
    domain: str | None = None,
    s3_endpoint: str | None = None,
    s3_bucket: str | None = None,
    otlp_endpoint: str | None = None,
) -> dict[str, str]:
    """Resolve platform- and app-declared non-secret settings for one (app, env)."""
    inst = (names_doc.get("instances") or {}).get(f"{app}:{env}") or {}
    resolved_domain = domain if domain is not None else str(inst.get("domain") or "")
    out: dict[str, str] = {}
    if resolved_domain:
        out["APP_PUBLIC_URL"] = f"https://{resolved_domain}"
    if s3_endpoint and s3_bucket:
        out["S3_ENDPOINT"] = s3_endpoint
        out["S3_BUCKET"] = s3_bucket
        out["S3_REGION"] = "us-east-1"
    elif inst.get("s3_target"):
        host, bucket = str(inst["s3_target"]).split("/", 1)
        out["S3_ENDPOINT"] = f"http://{host}:9000"
        out["S3_BUCKET"] = bucket
        out["S3_REGION"] = "us-east-1"
    shared = names_doc.get("shared") or {}
    otlp = shared.get("otlp") or {}
    if otlp_endpoint:
        out["OTEL_EXPORTER_OTLP_ENDPOINT"] = otlp_endpoint
    elif otlp.get("internal_host"):
        out["OTEL_EXPORTER_OTLP_ENDPOINT"] = f"http://{otlp['internal_host']}:{otlp['port']}"
    out["OTEL_SERVICE_NAME"] = f"infra3-{app}-{env}"
    an = shared.get("analytics") or {}
    if an.get("internal_host"):
        out["OPENPANEL_API_URL"] = f"http://{an['internal_host']}:{an['port']}"
    if an.get("ingest_host"):
        out["OPENPANEL_SCRIPT_URL"] = f"https://{an['ingest_host']}/op1.js"
    if public_files := inst.get("s3_public_endpoint"):
        out["S3_PUBLIC_ENDPOINT"] = public_files
    if browser_traces := otlp.get("browser_endpoint"):
        out["NEXT_PUBLIC_OTEL_EXPORTER_OTLP_ENDPOINT"] = browser_traces
    out["FORWARDED_ALLOW_IPS"] = names_doc["proxies"]
    out["GITHUB_ACTIONS"] = "false"
    if app_spec and app_spec.get("prefect"):
        out["PREFECT_API_URL"] = "http://prefect:4200/api"
        out["JOBS_QUEUE"] = f"{app}-{env}"
    declared = (app_spec or {}).get("settings") or (app_spec or {}).get("environment") or {}
    for key, raw_value in declared.items():
        if key == "OTEL_SERVICE_NAME" or key in _IDENTITY_KEYS:
            continue
        text = str(raw_value)
        if m := _DEFAULT_EXPR_RE.fullmatch(text):
            text = m.group(1)
        elif _REQUIRED_DOMAIN_RE.fullmatch(text):
            text = resolved_domain
        text = (
            text.replace("{domain}", resolved_domain)
            .replace("{env}", env)
            .replace("${ENVIRONMENT}", env)
        )
        out[key] = text
    return {k: v for k, v in out.items() if k not in _IDENTITY_KEYS}


def _app_declarations(root: Path) -> list[tuple[str, Path]]:
    services_dir = root / "services"
    if not services_dir.is_dir():
        return []
    return [
        (app_yaml.parent.name, app_yaml)
        for app_yaml in sorted(services_dir.glob("*/app.yaml"))
    ]


def generate_all(root: Path = REPO_ROOT, *, check_only: bool = False) -> list[str]:
    """Generate or check every services/<app>/compose.yaml that has an app.yaml."""
    facts = load_facts(root / "facts.yaml" if root != REPO_ROOT else FACTS_PATH)
    apps_facts = facts.get("apps") or {}
    drifted: list[str] = []
    for app_name, app_yaml in _app_declarations(root):
        if app_name not in apps_facts:
            raise ValueError(f"services/{app_name}/app.yaml has no matching apps.{app_name} entry")
        app_spec = yaml.safe_load(app_yaml.read_text(encoding="utf-8"))
        rendered = render_app_compose(app_name, app_spec, apps_facts[app_name])
        target = app_yaml.parent / "compose.yaml"
        current = target.read_text(encoding="utf-8") if target.is_file() else ""
        if current != rendered:
            if check_only:
                drifted.append(target.relative_to(root).as_posix())
            else:
                target.write_text(rendered, encoding="utf-8")
    return drifted


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--generate", action="store_true", help="Write generated compose.yaml files.")
    mode.add_argument("--check", action="store_true", help="Fail if any compose.yaml drifts.")
    parser.add_argument("--root", type=Path, default=REPO_ROOT, help="Repository root directory.")
    args = parser.parse_args(argv)
    drifted = generate_all(args.root.resolve(), check_only=args.check)
    if args.check and drifted:
        print(f"compose drift detected: {', '.join(drifted)}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
