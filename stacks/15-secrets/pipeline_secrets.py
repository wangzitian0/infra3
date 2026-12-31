#!/usr/bin/env python3
"""Fill the GitHub environment secrets from their sources, and name what changed by hand (#241).

The workflows say which secrets each environment needs; no second list is kept. A value that a
person holds arrives as SRC_<NAME>; `op run --env-file` supplies it, one file per environment,
and the file names its environment in SYNC_ENV. An AppRole pair is issued by the secret store and
written to every environment that uses it.

GitHub returns no secret value, so a wrong write cannot be undone. Each write records the time
that GitHub gives the secret, in the environment variable SECRETS_SYNC_RECORD: a later time means
a change by hand. A held value is replaced without --overwrite NAME only when this script wrote it
and nobody has touched it since. Only names are printed, never a value. Without --apply or --adopt
nothing is written.

  --env NAME          compare one environment
    --apply           write every supplied SRC_ value
    --adopt           write no secret; record the present times, so later changes by hand show
  --issue STAGING_X   issue the AppRole pair STAGING_X_ROLE_ID/SECRET_ID (also PROD_X, VAULT);
                      needs BAO_ADDR and BAO_TOKEN

Exit 0: nothing to do, or done. 1: there is something for a person, --apply or --adopt to do.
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
# A record that starts like this was taken by --adopt: the script has not written that value.
SEEN = "seen "
# GitHub gives each run this one itself.
BUILT_IN = {"GITHUB_TOKEN"}
# A secret is reachable only inside an expression. A string in it may hold "}}".
EXPRESSION = re.compile(r"\$\{\{((?:'[^']*'|[^'])*?)\}\}", re.DOTALL)
# In an expression: a named secret, a string (skipped whole), or any other use of the context.
SECRET = re.compile(
    r"(?<![\w.-])secrets(?:\.([A-Za-z_]\w*)|\[\s*'([A-Za-z_]\w*)'\s*\])"
    r"|'[^']*'"
    r"|(?<![\w.-])(secrets)(?![\w-])"
)


def strings(node):
    """Every text in a parsed workflow, keys included."""
    if isinstance(node, dict):
        for key, value in node.items():
            yield from strings(key)
            yield from strings(value)
    elif isinstance(node, list):
        for item in node:
            yield from strings(item)
    elif isinstance(node, str):
        yield node


def names_in(node) -> set[str]:
    found: set[str] = set()
    for text in strings(node):
        for expression in EXPRESSION.findall(text):
            for dotted, quoted, other in SECRET.findall(expression):
                if other:
                    raise CannotTell("a workflow computes a secret name; the names are unknown")
                if dotted or quoted:
                    # GitHub reads a name without regard to case and stores it in upper case.
                    found.add((dotted or quoted).upper())
    return found - BUILT_IN


def needed(workflows: Path) -> dict[str, set[str]]:
    """The secrets that the jobs of each environment name."""
    wanted: dict[str, set[str]] = {}
    for path in sorted([*workflows.glob("*.yml"), *workflows.glob("*.yaml")]):
        document = yaml.safe_load(path.read_text(encoding="utf-8"))
        shared = names_in(document.get("env"))
        for job in document.get("jobs", {}).values():
            environment = job.get("environment")
            if isinstance(environment, dict):
                environment = environment.get("name")
            if not environment:
                continue
            if "${{" in environment:
                raise CannotTell(f"{path.name} computes an environment; its secrets are unknown")
            wanted.setdefault(environment, set()).update(shared | names_in(job))
    return wanted


def gh(*args: str, stdin: str | None = None) -> str:
    # gh takes the repository from this checkout, never from GH_REPO, and gets no source value.
    env = {
        key: value
        for key, value in os.environ.items()
        if key != "GH_REPO" and not key.startswith(("SRC_", "BAO_"))
    }
    done = subprocess.run(
        ["gh", *args], input=stdin, capture_output=True, text=True, check=False, cwd=ROOT, env=env
    )
    if done.returncode != 0:
        # The arguments hold names only; a value goes through stdin.
        raise CannotTell(f"gh {' '.join(args[:3])} returned {done.returncode}")
    return done.stdout


def listed(environment: str, kind: str) -> list[dict]:
    """Every secret or variable of an environment; GitHub pages variables by 30 at most."""
    items: list[dict] = []
    page = 1
    while True:
        path = f"repos/{{owner}}/{{repo}}/environments/{environment}/{kind}"
        body = json.loads(gh("api", f"{path}?per_page=30&page={page}"))
        items += body[kind]
        if len(items) >= body["total_count"]:
            return items
        if not body[kind]:
            raise CannotTell(f"{environment} lists fewer {kind} than it says it holds")
        page += 1


def present(environment: str) -> dict[str, str]:
    """The names that the environment holds, each with the time of its last change."""
    return {item["name"]: item["updated_at"] for item in listed(environment, "secrets")}


def record_of(environment: str) -> dict[str, str]:
    for item in listed(environment, "variables"):
        if item["name"] == RECORD:
            record = json.loads(item["value"])
            if isinstance(record, dict) and all(isinstance(v, str) for v in record.values()):
                return record
            raise CannotTell(f"{RECORD} of {environment} is not a record of times")
    return {}


def guarded(names, held: dict[str, str], record: dict[str, str], overwrite) -> list[str]:
    """Held values that this script did not write, or that were touched since."""
    return sorted(
        name
        for name in set(names) & held.keys()
        if record.get(name) != held[name] and name not in overwrite
    )


def refuse(names: list[str], environment: str, say) -> int:
    say(
        f"refused, this script did not write what {environment} holds: {', '.join(names)}; "
        "name each with --overwrite NAME"
    )
    return 1


def keep(environment: str, entries: dict[str, str]) -> None:
    body = json.dumps(record_of(environment) | entries, sort_keys=True)
    gh("variable", "set", RECORD, "--env", environment, "--body", body)


def write(environment: str, values: dict[str, str], say) -> None:
    """Set each secret through stdin and record the time GitHub gave it."""
    done: list[str] = []
    try:
        for name, value in sorted(values.items()):
            gh("secret", "set", name, "--env", environment, stdin=value)
            done.append(name)
    finally:
        # A run that stops half way still says and records what it wrote.
        if done:
            say(f"{environment}: written: {', '.join(done)}")
            times = present(environment)
            keep(environment, {name: times[name] for name in done})


def findings(names: set[str], held: dict[str, str], record: dict[str, str]) -> dict[str, list]:
    return {
        "missing": sorted(names - held.keys()),
        "changed by hand since the last record": sorted(
            name
            for name in held.keys() & record.keys()
            if record[name].removeprefix(SEEN) != held[name]
        ),
        "no record yet, so a change by hand would not show": sorted(
            held.keys() & names - record.keys()
        ),
        "held, but no job uses it": sorted(held.keys() - names),
    }


def report(found: dict[str, list], say) -> bool:
    for title, listing in found.items():
        if listing:
            say(f"{title}: {', '.join(listing)}")
    return any(found.values())


def compare(args, settings, wanted: dict[str, set[str]], say) -> int:
    names = wanted.get(args.env)
    if names is None:
        raise CannotTell(f"no job uses the environment {args.env}")
    supplied = {
        key.removeprefix("SRC_"): value for key, value in settings.items() if key.startswith("SRC_")
    }
    # gh drops trailing line ends, so a value of only those would store an empty secret.
    if empty := sorted(f"SRC_{name}" for name, value in supplied.items() if not value.strip()):
        raise CannotTell(f"supplied but empty: {', '.join(empty)}")
    if unknown := sorted(supplied.keys() - names):
        raise CannotTell(f"no job of {args.env} uses: {', '.join(unknown)}; check the spelling")
    if unnamed := sorted(set(args.overwrite) - supplied.keys()):
        raise CannotTell(f"--overwrite without a supplied source: {', '.join(unnamed)}")
    # Two environments can need the very same names, so the source file says which it is for.
    if args.apply and settings.get("SYNC_ENV") != args.env:
        raise CannotTell(f"the sources must set SYNC_ENV={args.env}")

    held, record = present(args.env), record_of(args.env)
    say(f"environment: {args.env}")
    pending = report(findings(names, held, record), say)
    if unsupplied := sorted(names - supplied.keys()):
        say(f"no source supplied: {', '.join(unsupplied)}")

    if args.adopt:
        seen = {
            name: SEEN + held[name]
            for name in held.keys() & names
            if record.get(name, "").removeprefix(SEEN) != held[name]
        }
        if seen:
            keep(args.env, seen)
            say(f"recorded, nothing else written: {', '.join(sorted(seen))}")
    elif args.apply:
        if not supplied:
            raise CannotTell("nothing was supplied to write; give SRC_<NAME>")
        # GitHub shows no value, so a replaced one is gone for good.
        if refused := guarded(supplied, held, record, args.overwrite):
            return refuse(refused, args.env, say)
        write(args.env, supplied, say)
    else:
        say("something to do" if pending else "nothing to do")
        return 1 if pending else 0
    left = findings(names, present(args.env), record_of(args.env))
    return 1 if any(left.values()) else 0


def role_of(pair: str) -> str:
    if pair == "VAULT":
        return "infra3-ci-nonprod"
    if found := re.fullmatch(r"(PROD|STAGING)_([A-Z0-9_]+)", pair):
        environment = {"PROD": "production", "STAGING": "staging"}[found[1]]
        return f"infra3-{environment}-{found[2].lower().replace('_', '-')}"
    raise CannotTell(f"{pair} names no AppRole; use VAULT, PROD_<APP> or STAGING_<APP>")


def issue(args, settings, wanted: dict[str, set[str]], say) -> int:
    role = role_of(args.issue)
    # The two halves of a pair, by the names that the workflows use.
    halves = [f"{args.issue}_ROLE_ID", f"{args.issue}_SECRET_ID"]
    targets = sorted(env for env, names in wanted.items() if names.intersection(halves))
    if not targets:
        raise CannotTell(f"no job uses {' or '.join(halves)}")
    say(f"{role}: {' and '.join(halves)} go to {', '.join(targets)}")
    if unknown := sorted(set(args.overwrite) - set(halves)):
        raise CannotTell(f"--overwrite of a name the pair does not write: {', '.join(unknown)}")
    # Read every target first: one that cannot be written must not leave half a pair.
    code = 0
    for environment in targets:
        names = wanted[environment].intersection(halves)
        held, record = present(environment), record_of(environment)
        if refused := guarded(names, held, record, args.overwrite):
            code = refuse(refused, environment, say)
    if code:
        return code
    if not args.apply:
        say("nothing written; --apply issues a new secret id and writes the pair")
        return 1
    if missing := [name for name in ("BAO_ADDR", "BAO_TOKEN") if not settings.get(name)]:
        raise CannotTell(f"not set: {', '.join(missing)}")
    base = f"{settings['BAO_ADDR'].rstrip('/')}/v1/auth/approle/role/{role}"
    headers = {"X-Vault-Token": settings["BAO_TOKEN"]}
    status, body = call("GET", f"{base}/role-id", headers)
    if status != 200:
        raise CannotTell(f"reading the role id of {role} returned {status}")
    role_id = body["data"]["role_id"]
    status, body = call("POST", f"{base}/secret-id", headers, {})
    if status != 200:
        raise CannotTell(f"issuing a secret id of {role} returned {status}")
    pair = dict(zip(halves, (role_id, body["data"]["secret_id"]), strict=True))
    for environment in targets:
        write(environment, {n: v for n, v in pair.items() if n in wanted[environment]}, say)
    say("the running services keep the old secret id until their next release")
    return 0


def main(argv: list[str] | None = None, settings=None, say=print) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    target = parser.add_mutually_exclusive_group(required=True)
    target.add_argument("--env", help="a GitHub environment")
    target.add_argument("--issue", metavar="PAIR", help="VAULT, PROD_<APP> or STAGING_<APP>")
    action = parser.add_mutually_exclusive_group()
    action.add_argument("--apply", action="store_true", help="write; without it only report")
    action.add_argument("--adopt", action="store_true", help="record the present times only")
    parser.add_argument("--overwrite", action="append", default=[], metavar="NAME")
    args = parser.parse_args(argv)
    if args.issue and args.adopt:
        parser.error("--issue takes no --adopt")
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
