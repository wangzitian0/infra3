#!/usr/bin/env python3
"""Issue the monitoring read key that release acceptance reads (#241, #243).

Run by an operator with a higher-privilege token, never by CI. A stored key that the
monitoring server accepts is kept; otherwise a VIEWER key is created and stored. The
pipeline token is then allowed to read its own inputs under kv/ci/<env>/. No secret value
is printed.

Environment: SIGNOZ_URL, SIGNOZ_ADMIN_KEY, BAO_ADDR, BAO_TOKEN (writes the entry and the
policy), CI_BAO_TOKEN (the pipeline token whose read access is checked).
Without --apply the script writes nothing and reports what it would do.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import urllib.error
import urllib.request

NEEDED = ("SIGNOZ_URL", "SIGNOZ_ADMIN_KEY", "BAO_ADDR", "BAO_TOKEN", "CI_BAO_TOKEN")


class CannotTell(Exception):
    """A step could not be read or did not do what it should."""


def call(method: str, url: str, headers: dict, body: dict | None = None) -> tuple[int, dict]:
    data = None if body is None else json.dumps(body).encode()
    headers = {"Content-Type": "application/json", **headers}
    request = urllib.request.Request(url, data=data, method=method, headers=headers)
    try:
        with urllib.request.urlopen(request, timeout=30) as response:
            raw = response.read()
            return response.status, json.loads(raw) if raw else {}
    except urllib.error.HTTPError as error:
        return error.code, {}
    except (OSError, ValueError) as error:
        raise CannotTell(f"{method} {url}: {type(error).__name__}") from None


def key_works(signoz: str, key: str) -> bool:
    status, _ = call("GET", f"{signoz}/api/v1/rules", {"SIGNOZ-API-KEY": key})
    if status in (401, 403):
        return False
    if status != 200:
        raise CannotTell(f"the monitoring server answered {status} to a key check")
    return True


def capabilities(bao: str, token: dict, path: str) -> list[str]:
    status, body = call("POST", f"{bao}/v1/sys/capabilities-self", token, {"paths": [path]})
    if status != 200:
        raise CannotTell(f"asking what the pipeline token may do returned {status}")
    return body["data"][path]


def store_key(env: str, apply: bool, settings, path: str, say) -> None:
    signoz, bao = settings["SIGNOZ_URL"].rstrip("/"), settings["BAO_ADDR"].rstrip("/")
    writer = {"X-Vault-Token": settings["BAO_TOKEN"]}
    status, body = call("GET", f"{bao}/v1/{path}", writer)
    if status not in (200, 404):
        raise CannotTell(f"reading {path} returned {status}")
    entry = body["data"]["data"] if status == 200 else {}
    version = body["data"]["metadata"]["version"] if status == 200 else 0

    if entry.get("signoz_api_key") and key_works(signoz, entry["signoz_api_key"]):
        say(f"keep: {path} holds a key that the monitoring server accepts")
        return
    if not apply:
        say(f"would create: {path} has no working key")
        return
    status, body = call(
        "POST",
        f"{signoz}/api/v1/pats",
        {"SIGNOZ-API-KEY": settings["SIGNOZ_ADMIN_KEY"]},
        {"name": f"ci-{env}-acceptance", "role": "VIEWER", "expiresInDays": 0},
    )
    if status not in (200, 201):
        raise CannotTell(f"creating the key returned {status}; check the admin key")
    key = body["data"]["token"]
    if not key_works(signoz, key):
        raise CannotTell("the created key is not accepted")
    status, _ = call(
        "POST",
        f"{bao}/v1/{path}",
        writer,
        {"data": {**entry, "signoz_api_key": key}, "options": {"cas": version}},
    )
    if status != 200:
        raise CannotTell(f"writing {path} returned {status}; revoke the unused key")
    say(f"created: {path}")


def allow_pipeline_read(env: str, apply: bool, settings, path: str, say) -> None:
    bao = settings["BAO_ADDR"].rstrip("/")
    writer = {"X-Vault-Token": settings["BAO_TOKEN"]}
    pipeline = {"X-Vault-Token": settings["CI_BAO_TOKEN"]}
    if {"read", "root"} & set(capabilities(bao, pipeline, path)):
        say("keep: the pipeline token can read the entry")
        return
    status, body = call("GET", f"{bao}/v1/auth/token/lookup-self", pipeline)
    if status != 200:
        raise CannotTell(f"looking up the pipeline token returned {status}")
    names = [name for name in body["data"]["policies"] if name != "default"]
    if len(names) != 1:
        raise CannotTell(f"the pipeline token has {len(names)} policies, expected one")
    url = f"{bao}/v1/sys/policies/acl/{names[0]}"
    status, body = call("GET", url, writer)
    if status != 200:
        raise CannotTell(f"reading policy {names[0]} returned {status}")
    rules = body["data"]["policy"]
    inputs = f"kv/data/ci/{env}/*"
    named = any(f'path "{name}"' in rules for name in (path, inputs))
    if named or rules.lstrip().startswith("{"):
        raise CannotTell(f"policy {names[0]} cannot be extended safely; edit it by review")
    if not apply:
        say(f"would add: read on {inputs} to policy {names[0]}")
        return
    added = f'\n\npath "{inputs}" {{\n  capabilities = ["read"]\n}}\n'
    status, _ = call("PUT", url, writer, {"policy": rules.rstrip("\n") + added})
    if status not in (200, 204):
        raise CannotTell(f"writing policy {names[0]} returned {status}")
    if "read" not in capabilities(bao, pipeline, path):
        raise CannotTell("the pipeline token still cannot read the entry")
    say(f"added: read on {inputs} to policy {names[0]}")


def main(argv: list[str] | None = None, settings=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--env", default="production", choices=["staging", "production"])
    parser.add_argument("--apply", action="store_true", help="write; without it only report")
    args = parser.parse_args(argv)
    settings = os.environ if settings is None else settings
    missing = [name for name in NEEDED if not settings.get(name)]
    if missing:
        print(f"cannot tell: not set: {', '.join(missing)}", file=sys.stderr)
        return 3
    path = f"kv/data/ci/{args.env}/monitoring"
    try:
        store_key(args.env, args.apply, settings, path, print)
        allow_pipeline_read(args.env, args.apply, settings, path, print)
    except (CannotTell, KeyError, TypeError) as error:
        print(f"cannot tell: {type(error).__name__}: {error}", file=sys.stderr)
        return 3
    return 0


if __name__ == "__main__":
    sys.exit(main())
