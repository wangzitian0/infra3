#!/usr/bin/env python3
"""OpenPanel product-event read-back probe (exit 0/1/3) and idempotent client setup (#233)."""

from __future__ import annotations

import argparse
import http.client
import json
import os
import re
import secrets
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

from formal.model.probes.app_acceptance import ACCESS, facts_of, gated, names_of
from lib.names import encode as encode_name
from lib.ssot import load_facts

ROOT = Path(__file__).resolve().parents[3]
_TRACE_RE = re.compile(r"^[0-9a-f]{32}\Z")


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *_args: Any) -> None:
        return None


def http_call(
    method: str,
    url: str,
    headers: dict[str, str] | None = None,
    payload: dict[str, Any] | None = None,
    timeout: float = 20.0,
) -> tuple[int, dict[str, str], Any]:
    """Perform one JSON HTTP request without redirects; never echoes headers or secrets."""
    raw = json.dumps(payload).encode("utf-8") if payload is not None else None
    req_headers = {"User-Agent": "infra3-analytics-probe", **(headers or {})}
    if raw is not None:
        req_headers.setdefault("Content-Type", "application/json")
    req = urllib.request.Request(url, data=raw, headers=req_headers, method=method)
    opener = urllib.request.build_opener(_NoRedirect())
    try:
        with opener.open(req, timeout=timeout) as resp:
            text = resp.read().decode("utf-8", errors="replace")
            resp_hdrs = {k.lower(): v for k, v in resp.headers.items()}
            try:
                parsed = json.loads(text) if text.strip() else {}
            except ValueError:
                parsed = text
            return int(resp.status), resp_hdrs, parsed
    except urllib.error.HTTPError as exc:
        body_text = exc.read().decode("utf-8", errors="replace")
        resp_hdrs = {k.lower(): v for k, v in exc.headers.items()}
        exc.close()
        try:
            parsed = json.loads(body_text) if body_text.strip() else {}
        except ValueError:
            parsed = body_text
        return int(exc.code), resp_hdrs, parsed


def _bao_headers(settings: dict[str, str], call_fn=http_call) -> dict[str, str]:
    addr = (settings.get("BAO_ADDR") or "").rstrip("/")
    if not addr:
        raise ValueError("BAO_ADDR is not set")
    token = (settings.get("BAO_TOKEN") or "").strip()
    if token:
        return {"X-Vault-Token": token}
    role_id = (settings.get("BAO_ROLE_ID") or "").strip()
    secret_id = (settings.get("BAO_SECRET_ID") or "").strip()
    if not (role_id and secret_id):
        raise ValueError("BAO_TOKEN or BAO_ROLE_ID/BAO_SECRET_ID is not set")
    status, _hdrs, data = call_fn(
        "POST",
        f"{addr}/v1/auth/approle/login",
        None,
        {"role_id": role_id, "secret_id": secret_id},
    )
    if status != 200 or not isinstance(data, dict):
        raise ValueError(f"OpenBao AppRole login returned HTTP {status}")
    return {"X-Vault-Token": str(data["auth"]["client_token"])}


def _kv_read(
    addr: str, headers: dict[str, str], path: str, call_fn=http_call
) -> tuple[dict[str, str], int]:
    status, _hdrs, data = call_fn("GET", f"{addr}/v1/kv/data/{path}", headers)
    if status == 404:
        return {}, 0
    if status != 200 or not isinstance(data, dict):
        raise ValueError(f"OpenBao read kv/{path} returned HTTP {status}")
    inner = data.get("data") or {}
    version = int((inner.get("metadata") or {}).get("version") or 0)
    return dict(inner.get("data") or {}), version


def _count_matching(rows: list[Any], trace_id: str, services: set[str]) -> int:
    matched = 0
    for row in rows:
        if not isinstance(row, dict):
            continue
        props = row.get("properties")
        if isinstance(props, str):
            try:
                props = json.loads(props)
            except ValueError:
                continue
        if not isinstance(props, dict) or props.get("trace_id") != trace_id:
            continue
        svc = props.get("service")
        if svc is not None and svc not in services:
            continue
        matched += 1
    return matched


def _resolve_read_config(
    env: str, settings: dict[str, str], *, public: bool, api_url: str | None, call_fn=http_call
) -> tuple[str, str, str, dict[str, str]]:
    headers: dict[str, str] = {}
    if public:
        missing = [k for k in ACCESS if not settings.get(k)]
        if missing:
            raise ValueError(f"{', '.join(missing)} is not set")
        names, facts = names_of(env), facts_of(env)
        pub_host = (names.get("shared") or {}).get("analytics", {}).get("public_host")
        if not pub_host or "analytics" not in set(facts.get("public_routes") or ()):
            raise ValueError(f"the {env} stack declares no public analytics route")
        if not gated(f"https://{pub_host}"):
            raise ValueError(f"no Access gate answers at https://{pub_host}")
        base = f"https://{pub_host}/api"
        headers["CF-Access-Client-Id"] = settings[ACCESS[0]]
        headers["CF-Access-Client-Secret"] = settings[ACCESS[1]]
    elif api_url or settings.get("OPENPANEL_API_URL"):
        base = (api_url or settings["OPENPANEL_API_URL"]).rstrip("/")
    else:
        entry = names_of(env)["shared"]["analytics"]
        base = f"http://{entry['internal_host']}:{entry['port']}"

    read_id = (settings.get("OPENPANEL_READ_CLIENT_ID") or "").strip()
    read_secret = (settings.get("OPENPANEL_READ_CLIENT_SECRET") or "").strip()
    if not (read_id and read_secret) and (settings.get("BAO_ADDR") or "").strip():
        bao_addr = settings["BAO_ADDR"].rstrip("/")
        bao_hdrs = _bao_headers(settings, call_fn=call_fn)
        stored, _ver = _kv_read(bao_addr, bao_hdrs, f"ci/{env}/monitoring", call_fn=call_fn)
        read_id = str(stored.get("openpanel_read_client_id") or "").strip()
        read_secret = str(stored.get("openpanel_read_client_secret") or "").strip()
    if not (read_id and read_secret):
        raise ValueError(f"OpenPanel read credentials for {env} are not configured")
    return base, read_id, read_secret, headers


def check_product_events(
    app: str,
    env: str,
    trace_id: str,
    *,
    public: bool = False,
    api_url: str | None = None,
    timeout: float = 45.0,
    settings: dict[str, str] | None = None,
    call_fn=http_call,
    sleep_fn=time.sleep,
) -> int:
    """Exit 0 if trace_id events exist, 1 if absent or creds rejected, 3 if unreadable."""
    env_map = dict(os.environ if settings is None else settings)
    if not _TRACE_RE.match(trace_id):
        print(f"CANNOT TELL product events: invalid trace_id {trace_id!r}")
        return 3
    try:
        base, read_id, read_secret, extra_headers = _resolve_read_config(
            env, env_map, public=public, api_url=api_url, call_fn=call_fn
        )
    except (KeyError, ValueError, OSError, http.client.HTTPException) as exc:
        print(f"CANNOT TELL product events: {exc}")
        return 3

    url = f"{base.rstrip('/')}/export/events?includes=properties&limit=200"
    headers = {
        **extra_headers,
        "openpanel-client-id": read_id,
        "openpanel-client-secret": read_secret,
    }
    services = {f"{app}-{env}", f"infra3-{app}-{env}"}
    deadline = time.monotonic() + max(timeout, 0.0)
    while True:
        try:
            status, _hdrs, data = call_fn("GET", url, headers, None, 20.0)
        except (OSError, ValueError, http.client.HTTPException) as exc:
            print(f"CANNOT TELL product events: {type(exc).__name__}")
            return 3
        if status in (401, 403):
            print(f"FAIL product events: analytics rejected read credentials (HTTP {status})")
            return 1
        if status != 200 or not isinstance(data, dict) or not isinstance(data.get("data"), list):
            print(f"CANNOT TELL product events: export API returned HTTP {status}")
            return 3
        rows = data["data"]
        count = _count_matching(rows, trace_id, services)
        if count > 0:
            stray = _count_matching(rows, secrets.token_hex(16), services)
            if stray > 0:
                print(f"CANNOT TELL product events: negative control matched {stray} stray rows")
                return 3
            print(f"PASS product events of trace {trace_id}: {count} events")
            return 0
        if time.monotonic() >= deadline:
            print(f"FAIL product events of trace {trace_id}: 0 events")
            return 1
        sleep_fn(min(3.0, max(0.0, deadline - time.monotonic())))


def _session_cookie(headers: dict[str, str]) -> str:
    raw = headers.get("set-cookie", "")
    match = re.search(r"session=([^;\s,]+)", raw)
    if not match:
        raise ValueError("OpenPanel signUpEmail returned no session cookie")
    return f"session={match.group(1)}"


def _bootstrap_root(
    api_base: str,
    org_name: str,
    project_name: str,
    app_domain: str,
    cors_origins: list[str],
    email: str,
    pw: str,
    call_fn=http_call,
) -> tuple[str, str, str, str]:
    status, hdrs, body = call_fn(
        "POST",
        f"{api_base}/trpc/auth.signUpEmail",
        None,
        {
            "json": {
                "firstName": "Infra3",
                "lastName": "Admin",
                "email": email,
                "password": pw,
                "confirmPassword": pw,
            }
        },
    )
    if status != 200:
        raise ValueError(f"OpenPanel auth.signUpEmail returned HTTP {status}")
    cookie = _session_cookie(hdrs)
    status, _h, proj_body = call_fn(
        "POST",
        f"{api_base}/trpc/onboarding.project",
        {"Cookie": cookie},
        {
            "json": {
                "organization": org_name,
                "project": project_name,
                "domain": f"https://{app_domain}",
                "cors": cors_origins,
                "website": True,
                "app": True,
                "backend": True,
            }
        },
    )
    if status != 200 or not isinstance(proj_body, dict):
        raise ValueError(f"OpenPanel onboarding.project returned HTTP {status}")
    created = proj_body["result"]["data"]["json"]
    org_id = str(created["organizationId"])
    project_id = str(created["projectId"])
    status, _h, client_body = call_fn(
        "POST",
        f"{api_base}/trpc/client.create",
        {"Cookie": cookie},
        {
            "json": {
                "name": "infra3-root",
                "projectId": project_id,
                "organizationId": org_id,
                "type": "root",
            }
        },
    )
    if status != 200 or not isinstance(client_body, dict):
        raise ValueError(f"OpenPanel client.create(root) returned HTTP {status}")
    root_client = client_body["result"]["data"]["json"]
    return org_id, project_id, str(root_client["id"]), str(root_client["secret"])


def _flush_emitted(emitted: dict[str, str], credentials_fd: int | None) -> None:
    if not emitted or credentials_fd is None:
        return
    raw_out = (json.dumps(emitted) + "\n").encode("utf-8")
    written = 0
    while written < len(raw_out):
        written += os.write(credentials_fd, raw_out[written:])


def ensure_analytics_clients(
    app: str,
    env: str,
    manifest_path: Path,
    *,
    apply: bool = False,
    credentials_fd: int | None = None,
    settings: dict[str, str] | None = None,
    say=print,
    call_fn=http_call,
    provision_main=None,
) -> int:
    """Idempotently ensure OpenPanel project and write/read clients for (app, env)."""
    emitted: dict[str, str] = {}
    try:
        return _ensure_analytics_clients_inner(
            app,
            env,
            manifest_path,
            apply=apply,
            emitted=emitted,
            settings=settings,
            say=say,
            call_fn=call_fn,
            provision_main=provision_main,
        )
    finally:
        if apply:
            _flush_emitted(emitted, credentials_fd)


def _ensure_analytics_clients_inner(
    app: str,
    env: str,
    manifest_path: Path,
    *,
    apply: bool,
    emitted: dict[str, str],
    settings: dict[str, str] | None,
    say,
    call_fn,
    provision_main,
) -> int:
    env_map = dict(os.environ if settings is None else settings)
    facts = load_facts(ROOT / "facts.yaml")
    app_domain = encode_name(app, env, None, "domain", facts=facts)
    cors_origins = sorted(
        {
            f"https://{encode_name(app, slot_env, None, 'domain', facts=facts)}"
            for slot_env in facts["apps"][app]["envs"]
        }
    )
    secret_path = encode_name(app, env, None, "secret_path:app", facts=facts)
    shared_an = facts["shared"]["analytics"]
    api_base = (
        env_map.get("OPENPANEL_URL")
        or env_map.get("OPENPANEL_API_URL")
        or f"http://{shared_an['internal_label']}.in.{facts['domain']}:{shared_an['port']}"
    ).rstrip("/")
    bao_addr = (env_map.get("BAO_ADDR") or "").rstrip("/")
    bao_hdrs = _bao_headers(env_map, call_fn=call_fn)

    app_data, _app_ver = _kv_read(bao_addr, bao_hdrs, secret_path, call_fn=call_fn)
    project_name = f"{app}-{env}"
    root_id = (env_map.get("OPENPANEL_ROOT_CLIENT_ID") or "").strip()
    root_secret = (env_map.get("OPENPANEL_ROOT_CLIENT_SECRET") or "").strip()
    root_hdrs = (
        {"openpanel-client-id": root_id, "openpanel-client-secret": root_secret}
        if root_id and root_secret
        else {}
    )
    projects: list[dict[str, Any]] | None = None
    if root_hdrs:
        st, _h, body = call_fn("GET", f"{api_base}/manage/projects", root_hdrs)
        if st == 200 and isinstance(body, dict) and isinstance(body.get("data"), list):
            projects = body["data"]
        elif st != 401:
            say(f"cannot tell: GET /manage/projects returned HTTP {st}")
            return 3

    if projects is None:
        if not apply:
            say("would bootstrap: OpenPanel account, root client, project, and clients")
            return 1
        admin_email = (
            env_map.get("OPENPANEL_ADMIN_EMAIL") or f"openpanel-admin@{facts['domain']}"
        ).strip()
        admin_pw = (
            env_map.get("OPENPANEL_ADMIN_PASSWORD") or f"Op!{secrets.token_urlsafe(24)}"
        ).strip()
        org_id, _pid, root_id, root_secret = _bootstrap_root(
            api_base,
            "infra3",
            project_name,
            app_domain,
            cors_origins,
            admin_email,
            admin_pw,
            call_fn=call_fn,
        )
        emitted.update(
            {
                "admin_email": admin_email,
                "admin_password": admin_pw,
                "organization_id": org_id,
                "root_client_id": root_id,
                "root_client_secret": root_secret,
            }
        )
        root_hdrs = {"openpanel-client-id": root_id, "openpanel-client-secret": root_secret}
        say(f"bootstrapped: OpenPanel root client {root_id}")
        st, _h, body = call_fn("GET", f"{api_base}/manage/projects", root_hdrs)
        if st != 200 or not isinstance(body, dict):
            say(f"cannot tell: GET /manage/projects after bootstrap returned HTTP {st}")
            return 3
        projects = list(body.get("data") or [])

    project = next((p for p in projects if p.get("name") == project_name), None)
    pending = False
    if project is None:
        if not apply:
            say(f"would create project: {project_name}")
            return 1
        st, _h, body = call_fn(
            "POST",
            f"{api_base}/manage/projects",
            root_hdrs,
            {
                "name": project_name,
                "domain": f"https://{app_domain}",
                "cors": cors_origins,
                "types": ["website", "app", "backend"],
            },
        )
        if st not in (200, 201) or not isinstance(body, dict):
            say(f"cannot tell: POST /manage/projects returned HTTP {st}")
            return 3
        project = body["data"]
        say(f"created project: {project_name} ({project['id']})")
    else:
        existing_cors = set(project.get("cors") or [])
        if not set(cors_origins) <= existing_cors:
            merged_cors = sorted(existing_cors | set(cors_origins))
            if not apply:
                say(f"would update project cors: {project_name}")
                pending = True
            else:
                st, _h, _ = call_fn(
                    "PATCH",
                    f"{api_base}/manage/projects/{project['id']}",
                    root_hdrs,
                    {"cors": merged_cors},
                )
                if st != 200:
                    say(f"cannot tell: PATCH /manage/projects returned HTTP {st}")
                    return 3
                say(f"updated project cors: {project_name}")
        else:
            say(f"keep project: {project_name} ({project['id']})")

    project_id = str(project["id"])
    st, _h, body = call_fn("GET", f"{api_base}/manage/clients?projectId={project_id}", root_hdrs)
    if st != 200 or not isinstance(body, dict):
        say(f"cannot tell: GET /manage/clients returned HTTP {st}")
        return 3
    clients = list(body.get("data") or [])

    write_name = f"{project_name}-write"
    stored_wid = str(app_data.get("OPENPANEL_CLIENT_ID") or "")
    has_wsec = bool(app_data.get("OPENPANEL_CLIENT_SECRET"))
    write_ok = has_wsec and any(
        c.get("type") == "write" and c.get("id") == stored_wid for c in clients
    )
    if write_ok:
        say(f"keep write client: {stored_wid}")
    elif not apply:
        say(f"would create write client: {write_name}")
        pending = True
    else:
        st, _h, created_w = call_fn(
            "POST",
            f"{api_base}/manage/clients",
            root_hdrs,
            {"name": write_name, "projectId": project_id, "type": "write"},
        )
        if st not in (200, 201) or not isinstance(created_w, dict):
            say(f"cannot tell: POST /manage/clients(write) returned HTTP {st}")
            return 3
        new_wid = str(created_w["data"]["id"])
        new_wsec = str(created_w["data"]["secret"])
        if provision_main is None:
            import importlib.util

            spec = importlib.util.spec_from_file_location(
                "provision", ROOT / "stacks/15-secrets/provision.py"
            )
            mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(mod)
            provision_main = mod.main
        rc = provision_main(
            [
                "--app",
                app,
                "--env",
                env,
                "--manifest",
                str(manifest_path),
                "--apply",
                "--overwrite",
                "OPENPANEL_CLIENT_ID",
                "--overwrite",
                "OPENPANEL_CLIENT_SECRET",
            ],
            {
                **env_map,
                "EXTERNAL_OPENPANEL_CLIENT_ID": new_wid,
                "EXTERNAL_OPENPANEL_CLIENT_SECRET": new_wsec,
            },
        )
        if rc == 3:
            after_app, _ = _kv_read(bao_addr, bao_hdrs, secret_path, call_fn=call_fn)
            if (
                after_app.get("OPENPANEL_CLIENT_ID") != new_wid
                or after_app.get("OPENPANEL_CLIENT_SECRET") != new_wsec
            ):
                say(f"cannot tell: provision.py returned exit {rc}")
                return 3
        elif rc != 0:
            say(f"cannot tell: provision.py returned exit {rc}")
            return 3
        for stale in clients:
            if (
                stale.get("type") == "write"
                and stale.get("id") != new_wid
                and stale.get("name") in (write_name, f"{project_name} Client")
            ):
                call_fn("DELETE", f"{api_base}/manage/clients/{stale['id']}", root_hdrs)
        say(f"created write client: {new_wid}")

    read_name = f"{project_name}-read"
    stored_rid = (env_map.get("OPENPANEL_READ_CLIENT_ID") or "").strip()
    stored_rsec = (env_map.get("OPENPANEL_READ_CLIENT_SECRET") or "").strip()
    read_ok = False
    keep_rid = ""
    if stored_rid and stored_rsec:
        if any(c.get("type") == "read" and c.get("id") == stored_rid for c in clients):
            chk_st, _h, _ = call_fn(
                "GET",
                f"{api_base}/export/events?projectId={project_id}&limit=1",
                {"openpanel-client-id": stored_rid, "openpanel-client-secret": stored_rsec},
            )
            read_ok = chk_st == 200
            keep_rid = stored_rid
    else:
        existing_r = next(
            (c for c in clients if c.get("type") == "read" and c.get("name") == read_name), None
        )
        if existing_r is not None:
            read_ok = True
            keep_rid = str(existing_r["id"])
    if read_ok:
        say(f"keep read client: {keep_rid}")
    elif not apply:
        say(f"would create read client: {read_name}")
        pending = True
    else:
        st, _h, created_r = call_fn(
            "POST",
            f"{api_base}/manage/clients",
            root_hdrs,
            {"name": read_name, "projectId": project_id, "type": "read"},
        )
        if st not in (200, 201) or not isinstance(created_r, dict):
            say(f"cannot tell: POST /manage/clients(read) returned HTTP {st}")
            return 3
        new_rid = str(created_r["data"]["id"])
        new_rsec = str(created_r["data"]["secret"])
        chk_st, _h, _ = call_fn(
            "GET",
            f"{api_base}/export/events?projectId={project_id}&limit=1",
            {"openpanel-client-id": new_rid, "openpanel-client-secret": new_rsec},
        )
        if chk_st != 200:
            say(f"cannot tell: created read client failed export check (HTTP {chk_st})")
            return 3
        for stale in clients:
            if stale.get("type") == "read" and stale.get("name") == read_name:
                call_fn("DELETE", f"{api_base}/manage/clients/{stale['id']}", root_hdrs)
        emitted["project_id"] = project_id
        emitted["read_client_id"] = new_rid
        emitted["read_client_secret"] = new_rsec
        say(f"created read client: {new_rid}")

    return 1 if pending and not apply else 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("app")
    parser.add_argument("env", choices=("staging", "production"))
    parser.add_argument("--trace-id", required=True)
    parser.add_argument("--public", action="store_true")
    parser.add_argument("--api-url")
    parser.add_argument("--timeout", type=float, default=45.0)
    args = parser.parse_args(argv)
    return check_product_events(
        args.app,
        args.env,
        args.trace_id,
        public=args.public,
        api_url=args.api_url,
        timeout=args.timeout,
    )


if __name__ == "__main__":
    raise SystemExit(main())
