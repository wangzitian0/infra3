#!/usr/bin/env python3
"""Fill an app's OpenBao entry, each variable from one source (#241, infra2-sdk#680).

It keeps what exists and creates what is missing. Values that a program can make are made here
once. A value issued outside arrives as EXTERNAL_<NAME>; `op run --env-file` supplies it from
the environment's 1Password vault. The entry records the version that this script wrote, so a
later change by hand is found and named. Only names are printed, never a value.

Environment: BAO_ADDR, BAO_TOKEN, and any EXTERNAL_<NAME>. Without --apply nothing is written.
Exit 0: nothing to do, or done. 1: there is something for a person or --apply to do.
3: cannot tell.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import secrets
import sys
import urllib.parse
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT), str(Path(__file__).resolve().parent)]

from bao import CannotTell, call  # noqa: E402

from lib import names  # noqa: E402

# A store of the inventory: the password to make and the URL that carries it.
STORES = {
    "postgres": (
        "POSTGRES_PASSWORD",
        "DATABASE_URL",
        "postgresql://{user}:{pw}@postgres:5432/{db}",
    ),
    "redis": ("REDIS_PASSWORD", "REDIS_URL", "redis://:{pw}@redis:6379/0"),
}
# Accounts in a shared service. Code does not make them yet, so a missing one is reported.
OBJECT_STORE = ("S3_ACCESS_KEY", "S3_SECRET_KEY")
GENERATED = ("AUTH_TOKEN_SECRET",)


def with_password(url: str, password: str) -> str:
    """The same URL, host and database included, carrying another password."""
    parts = urllib.parse.urlsplit(url)
    userinfo, _, address = parts.netloc.rpartition("@")
    user = userinfo.partition(":")[0]
    netloc = f"{user}:{urllib.parse.quote(password, safe='')}@{address}"
    return urllib.parse.urlunsplit(parts._replace(netloc=netloc))


class Desired:
    """The entry that the sources ask for, and what a person still has to decide."""

    def __init__(self, current: dict, base: dict | None, overwrite: set[str]):
        self.current, self.base, self.overwrite = current, base, overwrite
        self.data = dict(current)
        self.covered: set[str] = set()
        self.added: list[str] = []
        self.updated: list[str] = []
        self.conflicts: list[str] = []
        self.missing: list[str] = []
        self.optional: list[str] = []

    def keep_or_create(self, name: str, make) -> None:
        self.covered.add(name)
        if not self.data.get(name):
            self.data[name] = make()
            self.added.append(name)

    def follow(self, name: str, want: str) -> None:
        """The source wins, but not over a stored value that it cannot explain."""
        self.covered.add(name)
        have = self.current.get(name)
        if have == want:
            return
        explained = self.base is not None and self.base.get(name) == have
        if have is None:
            self.added.append(name)
        elif explained or name in self.overwrite:
            self.updated.append(name)
        else:
            self.conflicts.append(name)
            return
        self.data[name] = want

    def store(self, password: str, url: str, template: str, user: str, db: str) -> None:
        held = self.data.get(url)
        carried = urllib.parse.urlsplit(held).password if held else None
        carried = urllib.parse.unquote(carried) if carried else None
        # What the URL already carries is the password: a new one would lock the app out.
        self.keep_or_create(password, lambda: carried or secrets.token_hex(24))
        secret = self.data[password]
        self.keep_or_create(
            url,
            lambda: template.format(user=user, db=db, pw=urllib.parse.quote(secret, safe="")),
        )
        if held and carried != secret:
            if url in self.overwrite:
                self.data[url] = with_password(held, secret)
                self.updated.append(url)
            else:
                self.conflicts.append(url)

    def require(self, name: str, needed: bool) -> None:
        self.covered.add(name)
        if not self.data.get(name):
            (self.missing if needed else self.optional).append(name)


def desired(app, env, facts, manifest, compose, current, base, external, overwrite) -> Desired:
    spec = facts["apps"][app]
    fields = {field["env"]: field for field in manifest["fields"]}
    source = {name: field.get("source") for name, field in fields.items()}
    needed = {
        name: bool(field.get("required") or env in field.get("required_in", ()))
        for name, field in fields.items()
    }
    want = Desired(current, base, overwrite)
    default = {
        key: (re.search(rf"{key}:-([A-Za-z0-9_]+)", compose) or [None, app.replace("-", "_")])[1]
        for key in ("POSTGRES_USER", "POSTGRES_DB")
    }
    for store in spec.get("stores", ()):
        if store in STORES:
            user = want.data.get("POSTGRES_USER") or default["POSTGRES_USER"]
            db = want.data.get("POSTGRES_DB") or default["POSTGRES_DB"]
            want.store(*STORES[store], user, db)
    for name, field_source in source.items():
        # A random object store key is useless until its account exists, so none is made.
        if name in want.covered or name in OBJECT_STORE:
            continue
        if name in GENERATED or field_source == "generated":
            want.keep_or_create(name, lambda: secrets.token_hex(32))
    if "APP_PUBLIC_URL" in fields:
        domain = names.encode(app, env, None, "domain", facts=facts)
        want.follow("APP_PUBLIC_URL", f"https://{domain}")

    made_here = set(want.covered)
    for name in sorted(external.keys() & made_here):
        raise CannotTell(f"{name} is made by this script; do not supply it")
    for name, value in sorted(external.items()):
        if "'" in value or "\n" in value:
            raise CannotTell(f"{name} holds a character that the app's env file cannot carry")
        want.follow(name, value)
    for name, field_source in source.items():
        if field_source == "external" and name not in want.covered:
            want.require(name, needed[name])
    if spec.get("bucket"):
        for name in OBJECT_STORE:
            if name not in want.covered:
                want.require(name, True)
    for name, field_source in source.items():
        if field_source == "service" and name not in want.covered:
            want.require(name, needed[name])
    return want


class Entry:
    """One KV v2 entry and the version that this script last wrote to it."""

    def __init__(self, address: str, token: str, path: str):
        self.data_url = f"{address}/v1/kv/data/{path}"
        self.meta_url = f"{address}/v1/kv/metadata/{path}"
        self.headers = {"X-Vault-Token": token}

    def read(self, version: int) -> dict | None:
        """The data of one version, or None when that version is gone."""
        status, body = call("GET", f"{self.data_url}?version={version}", self.headers)
        if status == 404:
            return None
        if status != 200:
            raise CannotTell(f"reading version {version} of the entry returned {status}")
        return body["data"]["data"]

    def state(self) -> tuple[dict, int, dict]:
        """The latest data, its version and the custom metadata; all empty for a new entry."""
        status, body = call("GET", self.meta_url, self.headers)
        if status == 404:
            return {}, 0, {}
        if status != 200:
            raise CannotTell(f"reading the entry's metadata returned {status}")
        version = body["data"]["current_version"]
        data = self.read(version) if version else {}
        if data is None:
            raise CannotTell(f"the latest version {version} is deleted; restore it first")
        return data, version, body["data"].get("custom_metadata") or {}

    def write(self, data: dict, cas: int) -> int:
        body = {"data": data, "options": {"cas": cas}}
        status, answer = call("POST", self.data_url, self.headers, body)
        if status != 200:
            raise CannotTell(f"writing the entry returned {status}")
        return answer["data"]["version"]

    def record(self, metadata: dict) -> None:
        status, _ = call("POST", self.meta_url, self.headers, {"custom_metadata": metadata})
        if status not in (200, 204):
            raise CannotTell(f"recording the written version returned {status}")


def run(args, settings, say) -> int:
    facts = yaml.safe_load((ROOT / "facts.yaml").read_text(encoding="utf-8"))
    service = ROOT / "services" / args.app
    manifest_path = Path(args.manifest or service / "env.manifest.json")
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    compose = (service / "compose.yaml").read_text(encoding="utf-8")
    path = names.encode(args.app, args.env, None, "secret_path:app", facts=facts)
    entry = Entry(settings["BAO_ADDR"].rstrip("/"), settings["BAO_TOKEN"], path)
    external = {
        key.removeprefix("EXTERNAL_"): value
        for key, value in settings.items()
        if key.startswith("EXTERNAL_") and value
    }

    current, version, metadata = entry.state()
    synced = int(metadata.get("synced_version") or 0) or None
    base = None
    if synced:
        base = current if synced == version else entry.read(synced)
        if base is None:
            say(f"version {synced}, the last one this script wrote, is gone")
            if not args.accept_hand_edits:
                say("refused: changes by hand cannot be named; --accept-hand-edits adopts them")
                return 1
    outside = set(filter(None, metadata.get("from_outside", "").split(","))) | external.keys()
    outside |= {f["env"] for f in manifest["fields"] if f.get("source") == "external"}
    hand = sorted(
        name
        for name in set(current) | set(base or {})
        if base is not None and current.get(name) != base.get(name)
    )
    start = dict(current)
    if args.revert_hand_edits:
        for name in hand:
            if name in base:
                start[name] = base[name]
            else:
                start.pop(name, None)
    want = desired(
        args.app, args.env, facts, manifest, compose, start, base, external, set(args.overwrite)
    )

    say(f"entry: kv/{path}")
    for title, values in (
        ("changed by hand since the last run", hand),
        ("add", want.added),
        ("update", want.updated),
        ("conflict, the store and the source differ", want.conflicts),
        ("missing", want.missing),
        ("missing, optional", want.optional),
        ("no declared source, kept", sorted(set(want.data) - want.covered)),
    ):
        if values:
            say(f"{title}: {', '.join(values)}")

    writes = want.data != current
    stale = bool(want.data) and synced != version
    if not args.apply:
        if stale and not synced:
            say("not yet adopted: --apply records this entry as the starting point")
        pending = writes or stale or want.conflicts or want.missing or hand
        say("something to do" if pending else "nothing to do")
        return 1 if pending else 0

    if hand and not (args.accept_hand_edits or args.revert_hand_edits):
        say("refused: decide with --accept-hand-edits or --revert-hand-edits")
        return 1
    # An accepted edit of a copied value would be undone by the next run that has the source.
    unsourced = sorted((set(hand) & outside) - external.keys())
    if args.accept_hand_edits and unsourced:
        say(f"refused: change {', '.join(unsourced)} at its source and supply it here")
        return 1
    if want.conflicts:
        say("refused: fix the source, or name each value to replace with --overwrite NAME")
        return 1
    if writes:
        version = entry.write(want.data, version)
    record = {
        **metadata,
        "synced_version": str(version),
        "from_outside": ",".join(sorted(outside & set(want.data))),
    }
    recorded = bool(want.data) and record != metadata
    if recorded:
        entry.record(record)
    if writes:
        say(f"written: version {version}")
    elif recorded:
        say(f"recorded: version {version} is the new starting point")
    else:
        say("nothing to change")
    return 1 if want.missing else 0


def main(argv: list[str] | None = None, settings=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--app", required=True)
    parser.add_argument("--env", required=True, choices=["staging", "production"])
    parser.add_argument("--apply", action="store_true", help="write; without it only report")
    parser.add_argument("--manifest", help="default: services/<app>/env.manifest.json")
    parser.add_argument("--overwrite", action="append", default=[], metavar="NAME")
    hand = parser.add_mutually_exclusive_group()
    hand.add_argument("--accept-hand-edits", action="store_true")
    hand.add_argument("--revert-hand-edits", action="store_true")
    args = parser.parse_args(argv)
    settings = os.environ if settings is None else settings
    missing = [name for name in ("BAO_ADDR", "BAO_TOKEN") if not settings.get(name)]
    if missing:
        print(f"cannot tell: not set: {', '.join(missing)}", file=sys.stderr)
        return 3
    try:
        return run(args, settings, print)
    except (CannotTell, KeyError, TypeError, ValueError, OSError) as error:
        print(f"cannot tell: {type(error).__name__}: {error}", file=sys.stderr)
        return 3


if __name__ == "__main__":
    sys.exit(main())
