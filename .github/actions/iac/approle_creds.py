#!/usr/bin/env python3
"""Build and validate TF_VAR_approle_credentials JSON for staging or production."""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path


def main(argv: list[str]) -> int:
    if len(argv) != 2 or argv[1] not in {"staging", "production"}:
        sys.stderr.write("Usage: approle_creds.py <staging|production>\n")
        return 2
    env_name = argv[1]
    prefix = "STAGING" if env_name == "staging" else "PROD"
    instances = json.loads(Path("names.json").read_text(encoding="utf-8")).get("instances", {})
    if env_name == "staging":
        found = {
            inst["app"]
            for inst in instances.values()
            if inst.get("env") == "staging"
            and Path("services", inst["app"], "compose.yaml").is_file()
        }
    else:
        pin = json.loads(Path("production.json").read_text(encoding="utf-8"))
        found = {"rustfs", *(pin.get("apps") or ())}
    required = sorted(app for app in found if f"{app}:{env_name}" in instances)
    creds: dict[str, dict[str, str]] = {}
    for app in dict.fromkeys(("rustfs", "canary", *required)):
        rid = (os.environ.get(f"{prefix}_{app.upper()}_ROLE_ID") or "").strip()
        sid = (os.environ.get(f"{prefix}_{app.upper()}_SECRET_ID") or "").strip()
        if rid and sid:
            creds[app] = {"role_id": rid, "secret_id": sid}
    missing = [app for app in required if app not in creds]
    if missing:
        sys.stderr.write(f"FAIL: missing {env_name} AppRole credentials for apps: {missing}\n")
        return 1
    print(json.dumps(creds))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
