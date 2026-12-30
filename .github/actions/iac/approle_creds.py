#!/usr/bin/env python3
"""Build and validate TF_VAR_approle_credentials JSON for staging or production."""

from __future__ import annotations

import json
import os
import re
import sys
from pathlib import Path


def _required_apps(env_name: str, names: dict) -> list[str]:
    instances = names.get("instances", {})
    if env_name == "staging":
        stg_tf = Path("stacks/30-apps/staging/main.tf").read_text(encoding="utf-8")
        return sorted(
            {
                app
                for app in re.findall(r'"services/([a-z0-9_]+)/compose\.yaml"', stg_tf)
                if f"{app}:staging" in instances
            }
        )
    if env_name == "production":
        prod_pin = json.loads(Path("production.json").read_text(encoding="utf-8"))
        return sorted(
            {
                app
                for app in ("rustfs", *(prod_pin.get("apps") or {}).keys())
                if f"{app}:production" in instances
            }
        )
    sys.stderr.write(f"FAIL: unknown environment {env_name!r} (expected staging or production)\n")
    sys.exit(2)


def main(argv: list[str]) -> int:
    if len(argv) != 2:
        sys.stderr.write("Usage: approle_creds.py <staging|production>\n")
        return 2
    env_name = argv[1]
    prefix = "STAGING" if env_name == "staging" else "PROD"
    creds: dict[str, dict[str, str]] = {}
    for app, suffix in (("rustfs", "RUSTFS"), ("canary", "CANARY")):
        rid = (os.environ.get(f"{prefix}_{suffix}_ROLE_ID") or "").strip()
        sid = (os.environ.get(f"{prefix}_{suffix}_SECRET_ID") or "").strip()
        if rid and sid and app not in creds:
            creds[app] = {"role_id": rid, "secret_id": sid}
    names = json.loads(Path("names.json").read_text(encoding="utf-8"))
    required_apps = _required_apps(env_name, names)
    bad = [
        app
        for app in required_apps
        if not isinstance(creds.get(app), dict)
        or not str(creds[app].get("role_id") or "").strip()
        or not str(creds[app].get("secret_id") or "").strip()
    ]
    if bad:
        sys.stderr.write(
            f"FAIL: missing non-empty {env_name} AppRole credentials for active apps: {bad}\n"
        )
        return 1
    print(json.dumps(creds))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
