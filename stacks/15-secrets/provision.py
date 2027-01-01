#!/usr/bin/env python3
"""Fill an app's OpenBao entry, each variable from one source (#241, infra2-sdk#680).

It keeps what exists and creates what is missing. Values that a program can make are made here
once. A value issued outside arrives as EXTERNAL_<NAME>; `op run --env-file` supplies it from
the environment's 1Password vault. The entry records what this script wrote, so a later change
by hand is found and named. A stored value is replaced without --overwrite only when this
script has seen it equal to its source. Only names are printed, never a value.

An app with a bucket and no key gets an account of its own in the object store (#579): the key is
stored first and then made there, so a run that stops half way is finished by the next one. A key
that a person made stays, and the store is not asked about it.

Environment: BAO_ADDR, BAO_TOKEN, any EXTERNAL_<NAME>, and STORE_ADDR when the object store is not
reached at the address the app uses. Without --apply nothing is written.
Exit 0: nothing to do, or done. 1: there is something for a person or --apply to do.
3: cannot tell, for example when the source of a copied value was not supplied.
"""

from __future__ import annotations

import argparse
import hashlib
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
from object_store import Account  # noqa: E402

from lib import names  # noqa: E402
from lib.compose import resolve_app_settings  # noqa: E402

# A store of the inventory: the password to make and the URL that carries it.
STORES = {
    "postgres": (
        "POSTGRES_PASSWORD",
        "DATABASE_URL",
        "postgresql://{user}:{pw}@postgres:5432/{db}",
    ),
    "redis": ("REDIS_PASSWORD", "REDIS_URL", "redis://:{pw}@redis:6379/0"),
}
# The account in the shared object store, made together or not at all: one without the other is a
# key that a person began, and its missing half is reported.
OBJECT_STORE = ("S3_ACCESS_KEY", "S3_SECRET_KEY")
# Built-in targets for platform and backup secrets that no app manifest describes (#528).
PORTAL_PROD_GENERATED = ("OTLP_CLICKHOUSE_READER_PASSWORD", "SIGNOZ_JWT_SECRET")
PORTAL_PROD_PAIRS = (
    ("OTLP_CLICKHOUSE_PASSWORD", "CLICKHOUSE_PASSWORD"),
    ("ANALYTICS_PG_PASSWORD", "POSTGRES_PASSWORD"),
    ("ANALYTICS_REDIS_PASSWORD", "REDIS_PASSWORD"),
    ("ANALYTICS_CLICKHOUSE_PASSWORD", "CLICKHOUSE_PASSWORD"),
    ("ANALYTICS_COOKIE_SECRET", "COOKIE_SECRET"),
)
BACKUP_HOST_SPECS = {
    "dokploy00": (
        "backup/production/dokploy00",
        (
            "BACKUP_AGE_PUBKEY",
            "OWNER_R2_ACCESS_KEY",
            "OWNER_R2_SECRET_KEY",
            "OWNER_R2_BUCKET",
            "OWNER_R2_S3_ENDPOINT",
        ),
    ),
}
APPROLE_SPECS = {
    "dokploy00": (
        ("snapshot-role_id", "snapshot-secret_id", "infra3-openbao-snapshot"),
        ("backup-env-role_id", "backup-env-secret_id", "infra3-backup-production-dokploy00"),
        ("trigger-role_id", "trigger-secret_id", "infra3-snapshot-trigger"),
    ),
}
# The custom metadata keys of this script; other keys stay as they are.
OURS = re.compile(
    r"synced_version|next_version|next_digest|(next_)?source\d+|outside\d+|service\d+"
)


def with_password(url: str, password: str) -> str:
    """The same URL, host and database included, carrying another password."""
    parts = urllib.parse.urlsplit(url)
    userinfo, _, address = parts.netloc.rpartition("@")
    user = userinfo.partition(":")[0]
    netloc = f"{user}:{urllib.parse.quote(password, safe='')}@{address}"
    return urllib.parse.urlunsplit(parts._replace(netloc=netloc))


def digest(data: dict) -> str:
    return hashlib.sha256(json.dumps(data, sort_keys=True).encode()).hexdigest()


def pack(key: str, items: set[str]) -> dict[str, str]:
    """Names as custom metadata, which takes 1 to 512 bytes in each value."""
    chunks: list[str] = []
    for item in sorted(items):
        if chunks and len(f"{chunks[-1]},{item}".encode()) <= 512:
            chunks[-1] += f",{item}"
        else:
            chunks.append(item)
    return {f"{key}{number}": chunk for number, chunk in enumerate(chunks, 1)}


def unpack(key: str, metadata: dict) -> set[str]:
    return {
        item
        for name, value in metadata.items()
        if re.fullmatch(rf"{key}\d+", name)
        for item in value.split(",")
    }


class Desired:
    """The entry that the sources ask for, and what a person still has to decide."""

    def __init__(self, current: dict, base: dict | None, copied: set[str], overwrite: set[str]):
        self.current, self.base, self.overwrite = current, base, overwrite
        self.copied = copied
        self.data = dict(current)
        self.covered: set[str] = set()
        self.compared: set[str] = set()
        self.matched: set[str] = set()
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
        """The source wins, but only over a value that is known to have come from it."""
        self.covered.add(name)
        self.compared.add(name)
        have = self.current.get(name)
        if have != want:
            explained = (
                name in self.copied and self.base is not None and self.base.get(name) == have
            )
            if have is None:
                self.added.append(name)
            elif explained or name in self.overwrite:
                self.updated.append(name)
            else:
                self.conflicts.append(name)
                return
            self.data[name] = want
        self.matched.add(name)

    def store(self, field: str, url: str, template: str, user: str, db: str) -> None:
        held = self.data.get(url)
        carried = urllib.parse.urlsplit(held).password if held else None
        carried = urllib.parse.unquote(carried) if carried else None
        # What the URL already carries is the password: a new one would lock the app out.
        self.keep_or_create(field, lambda: carried or secrets.token_hex(24))
        secret = self.data[field]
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


def desired(
    app,
    env,
    facts,
    manifest,
    compose,
    current,
    base,
    copied,
    external,
    overwrite,
    fallback_pairs=(),
    names_doc=None,
    app_spec=None,
) -> Desired:
    spec = facts["apps"].get(app, {}) if app else {}
    fields = {field["env"]: field for field in manifest["fields"]}
    source = {name: field.get("source") for name, field in fields.items()}
    needed = {
        name: bool(field.get("required") or env in field.get("required_in", ()))
        for name, field in fields.items()
    }
    if any("source" in f for f in manifest["fields"]):
        unsourced = sorted(
            n for n, f in fields.items() if not source[n] and (f.get("sensitive") or needed[n])
        )
        if unsourced:
            raise CannotTell(f"no source declared in manifest for: {', '.join(unsourced)}")
    read_by_app = set(re.findall(r"\b[A-Z][A-Z0-9_]+\b", compose))
    unknown = sorted(external.keys() - fields.keys() - current.keys() - read_by_app)
    if unknown:
        raise CannotTell(f"not a variable of this app: {', '.join(unknown)}; check the spelling")
    want = Desired(current, base, copied, overwrite)
    default = {
        key: (
            re.search(rf"{key}:-([A-Za-z0-9_]+)", compose) or [None, (app or "").replace("-", "_")]
        )[1]
        for key in ("POSTGRES_USER", "POSTGRES_DB")
    }
    for store in spec.get("stores", ()):
        if store in STORES:
            user, db = (
                external.get(key) or want.data.get(key) or default[key]
                for key in ("POSTGRES_USER", "POSTGRES_DB")
            )
            want.store(*STORES[store], user, db)
    for name, field_source in source.items():
        if field_source == "generated" and name not in want.covered and name not in OBJECT_STORE:
            want.keep_or_create(name, lambda: secrets.token_hex(32))
    for primary, fallback in fallback_pairs:
        if want.data.get(primary) or want.data.get(fallback):
            want.covered.add(primary if want.data.get(primary) else fallback)
        elif primary not in external:
            want.keep_or_create(primary, lambda: secrets.token_hex(24))
    if app and names_doc is not None and app in facts.get("apps", {}):
        platform_values = resolve_app_settings(app, env, facts, names_doc, app_spec)
    elif app:
        platform_values = {
            "APP_PUBLIC_URL": f"https://{names.encode(app, env, None, 'domain', facts=facts)}"
        }
    else:
        platform_values = {}
    for name, field_source in source.items():
        if field_source == "platform":
            if name in platform_values:
                want.follow(name, platform_values[name])
            else:
                want.covered.add(name)
        elif field_source is None and name in platform_values:
            want.follow(name, platform_values[name])

    made_here = set(want.covered)
    for name in sorted(external.keys() & made_here):
        raise CannotTell(f"{name} is made by this script; do not supply it")
    for name, value in sorted(external.items()):
        if "'" in value or "\x00" in value:
            raise CannotTell(f"{name} holds a character that the app's env file cannot carry")
        want.follow(name, value)
    if spec.get("bucket") and not any(want.data.get(name) for name in OBJECT_STORE):
        for name, value in zip(OBJECT_STORE, (f"{app}-{env}", secrets.token_hex(32)), strict=True):
            want.keep_or_create(name, lambda value=value: value)
    for name in OBJECT_STORE if spec.get("bucket") else ():
        if name not in want.covered:
            want.require(name, True)
    for name, field_source in source.items():
        if field_source in ("external", "service") and name not in want.covered:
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

    def record(self, metadata: dict, consequence: str) -> None:
        body = {"custom_metadata": metadata}
        try:
            status, _ = call("POST", self.meta_url, self.headers, body)
        except CannotTell as error:
            raise CannotTell(f"{error}; {consequence}") from None
        if status not in (200, 204):
            raise CannotTell(f"recording returned {status}; {consequence}")


def last_written(
    entry: Entry, current: dict, version: int, metadata: dict
) -> tuple[dict | None, int, set[str]]:
    """The data that this script last wrote, its version, and the names copied from a source."""
    intended = int(metadata.get("next_version") or 0)
    if 0 < intended <= version:
        data = current if intended == version else entry.read(intended)
        if data is not None and digest(data) == metadata.get("next_digest"):
            return data, intended, unpack("next_source", metadata)  # written, not yet recorded
    synced = int(metadata.get("synced_version") or 0)
    if not synced:
        return None, 0, set()
    data = current if synced == version else entry.read(synced)
    return data, synced, unpack("source", metadata)


def store_account(args, settings, facts: dict, names_doc: dict, data: dict) -> Account | None:
    """The app's account in the object store when this script makes it, None for any other key."""
    key_id, secret = (data.get(name) for name in OBJECT_STORE)
    if not (args.app and facts["apps"].get(args.app, {}).get("bucket") and secret):
        return None
    if key_id != f"{args.app}-{args.env}":
        return None
    path = names.encode("rustfs", args.env, None, "secret_path:app", facts=facts)
    admin, _, _ = Entry(settings["BAO_ADDR"].rstrip("/"), settings["BAO_TOKEN"], path).state()
    root = (admin.get("RUSTFS_ACCESS_KEY"), admin.get("RUSTFS_SECRET_KEY"))
    if not all(root):
        raise CannotTell(f"kv/{path} holds no key of the object store")
    given = resolve_app_settings(args.app, args.env, facts, names_doc)
    address = settings.get("STORE_ADDR") or given["S3_ENDPOINT"]
    return Account(address, root, key_id, given["S3_BUCKET"])


def target_spec(args, facts: dict) -> tuple[str, dict, str, tuple]:
    """Return (kv_path, manifest, compose_text, fallback_pairs) for an app or backup host."""
    if args.backup_host:
        path, keys = BACKUP_HOST_SPECS[args.backup_host]
        fields = [{"env": k, "source": "external", "required": True} for k in keys]
        return path, {"fields": fields}, "", ()
    service = ROOT / "services" / args.app
    if args.app == "portal" and args.env == "production" and not args.manifest:
        fields = [
            {"env": k, "source": "generated", "required": True} for k in PORTAL_PROD_GENERATED
        ]
        fields.append({"env": "GH_ADMIN_RO_TOKEN", "source": "external", "required": True})
        compose = "\n".join(
            (ROOT / "services" / name / "compose.yaml").read_text(encoding="utf-8")
            for name in ("otlp", "analytics")
        )
        path = names.encode(args.app, args.env, None, "secret_path:app", facts=facts)
        return path, {"fields": fields}, compose, PORTAL_PROD_PAIRS
    manifest_path = Path(args.manifest or service / "env.manifest.json")
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    compose = (service / "compose.yaml").read_text(encoding="utf-8")
    path = names.encode(args.app, args.env, None, "secret_path:app", facts=facts)
    return path, manifest, compose, ()


def _read_approle_file(path: Path, ssh_host: str | None) -> tuple[int, str] | None:
    if not ssh_host:
        if not path.is_file():
            return None
        return path.stat().st_mode & 0o777, path.read_text(encoding="utf-8").strip()
    import shlex
    import subprocess

    q = shlex.quote(str(path))
    cmd = f"sudo -n sh -c 'test -f {q} || exit 44; stat -c %a {q}; cat {q}'"
    done = subprocess.run(
        ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=10", ssh_host, cmd],
        capture_output=True,
        text=True,
        check=False,
    )
    if done.returncode == 44:
        return None
    if done.returncode != 0:
        raise CannotTell(f"cannot read {path} on {ssh_host} (rc={done.returncode})")
    mode_s, _, content = done.stdout.partition("\n")
    return int(mode_s.strip(), 8), content.strip()


def _write_approle_file(path: Path, content: str, ssh_host: str | None) -> None:
    import subprocess

    if not ssh_host:
        done = subprocess.run(
            ["install", "-D", "-m", "0600", "/dev/stdin", str(path)],
            input=content,
            capture_output=True,
            text=True,
            check=False,
        )
        if done.returncode != 0:
            raise CannotTell(f"cannot write {path} (rc={done.returncode})")
        return
    import shlex

    q = shlex.quote(str(path))
    cmd = f"sudo -n sh -c 'umask 077; cat > {q} && chown root:root {q} && chmod 0600 {q}'"
    done = subprocess.run(
        ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=10", ssh_host, cmd],
        input=content,
        capture_output=True,
        text=True,
        check=False,
    )
    if done.returncode != 0:
        raise CannotTell(f"cannot write {path} on {ssh_host} (rc={done.returncode})")


def run_approles(args, settings, say) -> int:
    address = settings["BAO_ADDR"].rstrip("/")
    headers = {"X-Vault-Token": settings["BAO_TOKEN"]}
    approle_dir = Path(args.approle_dir)
    ssh_host = args.ssh_host
    pairs = APPROLE_SPECS[args.approle_host]
    bad: list[tuple[str, str, str, str]] = []
    missing_names: list[str] = []
    for role_file, secret_file, role in pairs:
        st, body = call("GET", f"{address}/v1/auth/approle/role/{role}/role-id", headers)
        if st != 200:
            raise CannotTell(f"reading role_id of {role} returned {st}")
        expected_rid = str(body["data"]["role_id"])
        rf = _read_approle_file(approle_dir / role_file, ssh_host)
        sf = _read_approle_file(approle_dir / secret_file, ssh_host)
        ok = rf is not None and sf is not None and rf[0] == 0o600 and sf[0] == 0o600
        if ok:
            ok = rf[1] == expected_rid and bool(sf[1])
        if ok:
            lst, _ = call(
                "POST",
                f"{address}/v1/auth/approle/login",
                {},
                {"role_id": rf[1], "secret_id": sf[1]},
            )
            ok = lst == 200
        if not ok:
            bad.append((role_file, secret_file, role, expected_rid))
            missing_names.extend((role_file, secret_file))
    say(f"approle dir: {approle_dir}" + (f" ({ssh_host})" if ssh_host else ""))
    if not bad:
        say("nothing to do")
        return 0
    say(f"missing or invalid: {', '.join(missing_names)}")
    if not args.apply:
        say("something to do")
        return 1
    written: list[str] = []
    for role_file, secret_file, role, expected_rid in bad:
        st, body = call("POST", f"{address}/v1/auth/approle/role/{role}/secret-id", headers, {})
        if st != 200:
            raise CannotTell(f"issuing secret_id of {role} returned {st}")
        _write_approle_file(approle_dir / role_file, expected_rid, ssh_host)
        _write_approle_file(approle_dir / secret_file, str(body["data"]["secret_id"]), ssh_host)
        written.extend((role_file, secret_file))
    say(f"written: {', '.join(written)}")
    return 0


def run(args, settings, say) -> int:
    if args.approle_host:
        return run_approles(args, settings, say)
    facts = yaml.safe_load((ROOT / "facts.yaml").read_text(encoding="utf-8"))
    names_path = ROOT / "names.json"
    names_doc = json.loads(names_path.read_text(encoding="utf-8")) if names_path.is_file() else None
    app_yaml = ROOT / "services" / args.app / "app.yaml" if args.app else None
    app_spec = (
        yaml.safe_load(app_yaml.read_text(encoding="utf-8"))
        if app_yaml and app_yaml.is_file()
        else None
    )
    path, manifest, compose, fallback_pairs = target_spec(args, facts)
    entry = Entry(settings["BAO_ADDR"].rstrip("/"), settings["BAO_TOKEN"], path)
    external = {
        key.removeprefix("EXTERNAL_"): value
        for key, value in settings.items()
        if key.startswith("EXTERNAL_")
    }
    if empty := sorted(f"EXTERNAL_{name}" for name, value in external.items() if not value):
        raise CannotTell(f"supplied but empty: {', '.join(empty)}")

    current, version, metadata = entry.state()
    base, synced, copied = last_written(entry, current, version, metadata)
    if synced and base is None:
        say(f"version {synced}, the last one this script wrote, is gone")
        if not args.accept_hand_edits:
            say("refused: changes by hand cannot be named; --accept-hand-edits adopts them")
            return 1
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
    # A value that was changed by hand no longer counts as copied from its source.
    still = set() if base is None else copied - set([] if args.revert_hand_edits else hand)
    want = desired(
        args.app,
        args.env or "production",
        facts,
        manifest,
        compose,
        start,
        base,
        still,
        external,
        set(args.overwrite),
        fallback_pairs=fallback_pairs,
        names_doc=names_doc,
        app_spec=app_spec,
    )
    declared = {f["env"] for f in manifest["fields"] if f.get("source") == "external"}
    known_service = unpack("service", metadata) - (set() if args.revert_hand_edits else set(hand))
    service_issued = {
        f["env"] for f in manifest["fields"] if f.get("source") == "service"
    } | known_service
    # A name that had an outside source keeps it, also after a change by hand was accepted.
    outside = (unpack("outside", metadata) | external.keys()) - service_issued
    kept_service = service_issued & want.data.keys()
    unchecked = sorted(
        name
        for name in (still | declared | outside) - service_issued - want.compared
        if want.data.get(name)
    )
    sourced = (still | want.matched) & want.data.keys()

    say(f"entry: kv/{path}")
    for title, values in (
        ("changed by hand since the last run", hand),
        ("add", want.added),
        ("update", want.updated),
        ("conflict, the store and the source differ", want.conflicts),
        ("missing", want.missing),
        ("missing, optional", want.optional),
        ("not compared, its source was not supplied", unchecked),
        ("no declared source, kept", sorted(set(want.data) - want.covered - set(unchecked))),
    ):
        if values:
            say(f"{title}: {', '.join(values)}")

    account = store_account(args, settings, facts, names_doc, want.data)
    key = OBJECT_STORE[1]
    held = None if key in want.added else want.data.get(key)
    absent, wrong = account.look(held) if account else ([], [])
    for title, values in (
        ("object store, to make", absent),
        ("object store, for a person", wrong),
    ):
        if values:
            say(f"{title}: {', '.join(values)}")

    writes = want.data != current
    if not args.apply:
        if want.data and not synced:
            say("not yet adopted: --apply records this entry as the starting point")
        stale = bool(want.data) and synced != version
        pending = writes or stale or want.conflicts or want.missing or hand or absent or wrong
        say("cannot tell" if unchecked else "something to do" if pending else "nothing to do")
        return 3 if unchecked else 1 if pending else 0

    if hand and not (args.accept_hand_edits or args.revert_hand_edits):
        say("refused: decide with --accept-hand-edits or --revert-hand-edits")
        return 1
    if want.conflicts:
        say("refused: fix the source, or name each value to replace with --overwrite NAME")
        return 1
    if wrong:
        say("refused: the account in the object store is not replaced; a person decides")
        return 1
    others = {key: value for key, value in metadata.items() if not OURS.fullmatch(key)}
    if writes:
        # Record the intent first: if the record after the write fails, the next run knows it.
        intent = {**others, "next_version": str(version + 1), "next_digest": digest(want.data)}
        intent |= pack("next_source", sourced) | pack("outside", outside)
        intent |= pack("service", kept_service)
        if synced:
            intent |= {"synced_version": str(synced), **pack("source", copied)}
        entry.record(intent, "nothing was written")
        version = entry.write(want.data, version)
    record = {**others, "synced_version": str(version), **pack("source", sourced)}
    record |= pack("outside", outside & want.data.keys()) | pack("service", kept_service)
    recorded = bool(want.data) and record != metadata
    if recorded:
        entry.record(
            record,
            f"version {version} is written; the next run picks it up"
            if writes
            else "nothing was written",
        )
    if absent:
        account.make(absent, want.data[key])
        say(f"made in the object store: {', '.join(absent)}")
    if writes:
        say(f"written: version {version}")
    elif recorded:
        say(f"recorded: version {version} is the new starting point")
    elif not absent:
        say("nothing to change")
    return 3 if unchecked else 1 if want.missing else 0


def main(argv: list[str] | None = None, settings=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    target = parser.add_mutually_exclusive_group(required=True)
    target.add_argument("--app")
    target.add_argument("--backup-host", choices=sorted(BACKUP_HOST_SPECS))
    target.add_argument("--approle-host", choices=sorted(APPROLE_SPECS))
    parser.add_argument("--env", choices=["staging", "production"])
    parser.add_argument("--approle-dir", default="/etc/openbao/approle")
    parser.add_argument("--ssh-host", default=None)
    parser.add_argument("--apply", action="store_true", help="write; without it only report")
    parser.add_argument("--manifest", help="default: services/<app>/env.manifest.json")
    parser.add_argument("--overwrite", action="append", default=[], metavar="NAME")
    hand = parser.add_mutually_exclusive_group()
    hand.add_argument("--accept-hand-edits", action="store_true")
    hand.add_argument("--revert-hand-edits", action="store_true")
    args = parser.parse_args(argv)
    if args.app and not args.env:
        parser.error("--env is required with --app")
    settings = os.environ if settings is None else settings
    missing = [name for name in ("BAO_ADDR", "BAO_TOKEN") if not settings.get(name)]
    if missing:
        print(f"cannot tell: not set: {', '.join(missing)}", file=sys.stderr)
        return 3
    try:
        return run(args, settings, print)
    except CannotTell as error:
        print(f"cannot tell: {error}", file=sys.stderr)
        return 3
    except Exception as error:  # the text of a parse error can quote a stored value
        print(f"cannot tell: {type(error).__name__}", file=sys.stderr)
        return 3


if __name__ == "__main__":
    sys.exit(main())
