#!/usr/bin/env python3
"""Fill the GitHub environment secrets from their sources, and name what changed by hand (#241).

The workflows say which secrets each environment needs; no second list is kept. A value that a
person holds arrives as SRC_<NAME>; `op run --env-file` supplies it, one file per environment.
An AppRole pair is issued by the secret store and written to every environment that uses it.
GitHub returns no secret value, so each write records the time that GitHub gives the secret in
the environment variable SECRETS_SYNC_RECORD: a later time means a change by hand. Only names
are printed, never a value. Without --apply nothing is written.

  --env NAME          compare one environment; with --apply write every supplied SRC_ value
  --issue STAGING_X   issue the AppRole pair STAGING_X_ROLE_ID/SECRET_ID (also PROD_X, VAULT);
                      needs BAO_ADDR and BAO_TOKEN

Exit 0: nothing to do, or done. 1: there is something for a person or --apply to do.
3: cannot tell.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(Path(__file__).resolve().parent))

from bao import CannotTell, call  # noqa: E402

RECORD = "SECRETS_SYNC_RECORD"
# GitHub gives each run this one itself.
BUILT_IN = {"GITHUB_TOKEN"}


def needed(workflows: Path) -> dict[str, set[str]]:
    """The secrets that the jobs of each environment name."""
    wanted: dict[str, set[str]] = {}
    for path in sorted(workflows.glob("*.yml")):
        for job in yaml.safe_load(path.read_text(encoding="utf-8")).get("jobs", {}).values():
            environment = job.get("environment")
            if isinstance(environment, dict):
                environment = environment.get("name")
            if environment:
                names = set(re.findall(r"\bsecrets\.([A-Z][A-Z0-9_]*)", yaml.safe_dump(job)))
                wanted.setdefault(environment, set()).update(names - BUILT_IN)
    return wanted


def gh(*args: str, stdin: str | None = None) -> str:
    done = subprocess.run(
        ["gh", *args], input=stdin, capture_output=True, text=True, check=False, cwd=ROOT
    )
    if done.returncode != 0:
        # The arguments hold names only; a value goes through stdin.
        raise CannotTell(f"gh {' '.join(args[:3])} returned {done.returncode}")
    return done.stdout


def listed(environment: str, kind: str) -> list[dict]:
    path = f"repos/{{owner}}/{{repo}}/environments/{environment}/{kind}?per_page=100"
    body = json.loads(gh("api", path))
    if body["total_count"] != len(body[kind]):
        raise CannotTell(f"{environment} holds more {kind} than one page lists")
    return body[kind]


def present(environment: str) -> dict[str, str]:
    """The names that the environment holds, each with the time of its last change."""
    return {item["name"]: item["updated_at"] for item in listed(environment, "secrets")}


def record_of(environment: str) -> dict[str, str]:
    for item in listed(environment, "variables"):
        if item["name"] == RECORD:
            return json.loads(item["value"])
    return {}


def write(environment: str, values: dict[str, str], say) -> None:
    """Set each secret through stdin and record the time GitHub gave it."""
    done: list[str] = []
    try:
        for name, value in sorted(values.items()):
            gh("secret", "set", name, "--env", environment, stdin=value)
            done.append(name)
    finally:
        # A run that stops half way still records what it wrote.
        if done:
            times = present(environment)
            record = record_of(environment) | {name: times[name] for name in done}
            body = json.dumps(record, sort_keys=True)
            gh("variable", "set", RECORD, "--env", environment, "--body", body)
            say(f"{environment}: written: {', '.join(done)}")


def compare(args, settings, wanted: dict[str, set[str]], say) -> int:
    names = wanted.get(args.env)
    if names is None:
        raise CannotTell(f"no job uses the environment {args.env}")
    supplied = {
        key.removeprefix("SRC_"): value for key, value in settings.items() if key.startswith("SRC_")
    }
    if empty := sorted(f"SRC_{name}" for name, value in supplied.items() if not value):
        raise CannotTell(f"supplied but empty: {', '.join(empty)}")
    if unknown := sorted(supplied.keys() - names):
        raise CannotTell(f"no job of {args.env} uses: {', '.join(unknown)}; check the spelling")

    held, record = present(args.env), record_of(args.env)
    say(f"environment: {args.env}")
    findings = {
        "missing": sorted(names - held.keys()),
        "changed by hand since the last sync": sorted(
            name for name in held.keys() & record.keys() if held[name] != record[name]
        ),
        "never written by this script": sorted(held.keys() & names - record.keys()),
        "held, but no job uses it": sorted(held.keys() - names),
    }
    for title, found in findings.items():
        if found:
            say(f"{title}: {', '.join(found)}")
    if unsupplied := sorted(names - supplied.keys()):
        say(f"no source supplied: {', '.join(unsupplied)}")

    if not args.apply:
        pending = any(findings.values())
        say("something to do" if pending else "nothing to do")
        return 1 if pending else 0
    if not supplied:
        raise CannotTell("nothing was supplied to write; give SRC_<NAME>")
    write(args.env, supplied, say)
    left = sorted(names - held.keys() - supplied.keys())
    return 1 if left else 0


def role_of(pair: str) -> str:
    if pair == "VAULT":
        return "infra3-ci-nonprod"
    if found := re.fullmatch(r"(PROD|STAGING)_([A-Z0-9_]+)", pair):
        environment = {"PROD": "production", "STAGING": "staging"}[found[1]]
        return f"infra3-{environment}-{found[2].lower().replace('_', '-')}"
    raise CannotTell(f"{pair} names no AppRole; use VAULT, PROD_<APP> or STAGING_<APP>")


def issue(args, settings, wanted: dict[str, set[str]], say) -> int:
    role = role_of(args.issue)
    role_name, secret_name = f"{args.issue}_ROLE_ID", f"{args.issue}_SECRET_ID"
    targets = sorted(env for env, names in wanted.items() if {role_name, secret_name} & names)
    if not targets:
        raise CannotTell(f"no job uses {secret_name}")
    say(f"{role}: {role_name} and {secret_name} go to {', '.join(targets)}")
    if not args.apply:
        say("nothing written; --apply issues a new secret id and writes the pair")
        return 1
    if missing := [name for name in ("BAO_ADDR", "BAO_TOKEN") if not settings.get(name)]:
        raise CannotTell(f"not set: {', '.join(missing)}")
    base = f"{settings['BAO_ADDR'].rstrip('/')}/v1/auth/approle/role/{role}"
    headers = {"X-Vault-Token": settings["BAO_TOKEN"]}
    # Read every target first: a token that cannot list them must not leave half a pair.
    for environment in targets:
        present(environment)
    status, body = call("GET", f"{base}/role-id", headers)
    if status != 200:
        raise CannotTell(f"reading the role id of {role} returned {status}")
    role_id = body["data"]["role_id"]
    status, body = call("POST", f"{base}/secret-id", headers, {})
    if status != 200:
        raise CannotTell(f"issuing a secret id of {role} returned {status}")
    pair = {role_name: role_id, secret_name: body["data"]["secret_id"]}
    for environment in targets:
        write(environment, {n: v for n, v in pair.items() if n in wanted[environment]}, say)
    say("the running services keep the old secret id until their next release")
    return 0


def main(argv: list[str] | None = None, settings=None, say=print) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    target = parser.add_mutually_exclusive_group(required=True)
    target.add_argument("--env", help="a GitHub environment")
    target.add_argument("--issue", metavar="PAIR", help="VAULT, PROD_<APP> or STAGING_<APP>")
    parser.add_argument("--apply", action="store_true", help="write; without it only report")
    args = parser.parse_args(argv)
    settings = os.environ if settings is None else settings
    try:
        wanted = needed(ROOT / ".github" / "workflows")
        return (issue if args.issue else compare)(args, settings, wanted, say)
    except CannotTell as error:
        print(f"cannot tell: {error}", file=sys.stderr)
        return 3
    except Exception as error:  # the text of a parse error can quote a value
        print(f"cannot tell: {type(error).__name__}", file=sys.stderr)
        return 3


if __name__ == "__main__":
    sys.exit(main())
