"""stacks/15-secrets/prod plan policies (issue 496) against the older check, on more plans.

`test_plan_policy.py` runs the fixtures. This file runs what the fixtures cannot list: every
role against every path shape, and the policies that the stack renders today.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
from itertools import product
from pathlib import Path

import pytest

from formal.engine.verify import verify_stack_plan
from formal.model.extractors.openbao_policy import validate_openbao_policy_least_privilege

ROOT = Path(__file__).resolve().parents[1]
STACK = "stacks/15-secrets/prod"
POLICY = ROOT / ".github" / "actions" / "iac" / "policy"
WRAPPER = POLICY.parent / "run_iac_stack.sh"

# A role: the resource name and the policy name.
ROLES = [
    ("ci_nonprod", "infra3-ci-nonprod"),
    ("openbao_snapshot", "infra3-openbao-snapshot"),
    ("snapshot_trigger", "infra3-snapshot-trigger"),
    ("prod_apps", "infra3-production-canary"),
    ("staging_apps", "infra3-staging-canary"),
    ("prod_backups", "infra3-backup-production-dokploy00"),
    ("ci_monitoring", "infra3-ci-staging-monitoring"),
    ("other", "infra3-other"),
]
PATHS = [
    "*",
    "+",
    "kv/*",
    "kv/data/*",
    "kv/data/x",
    "kv/data/+/production/*",
    "kv/data/+/staging/*",
    "kv/metadata/+/staging/*",
    "kv/metadata/*",
    "kv/metadata/x/y",
    "kv/metadata/../data/x",
    "kv/data/+/+/x",
    "kv/data/canary/production/app",
    "kv/data/canary/production/*",
    "kv/data/canary/staging/app",
    "kv/metadata/canary/staging/app",
    "kv/data/truealpha/staging/app",
    "kv/data/truealpha/production/app",
    "kv/data/ca*/staging/app",
    "kv/data/backup/production/dokploy00",
    "kv/data/backup/production/data00",
    "kv/data/ci/staging/monitoring",
    "kv/data/ci/production/monitoring",
    "sys/*",
    "sys/mounts",
    "sys/mounts/*",
    "sys/auth",
    "sys/policy",
    "sys/policies/*",
    "sys/policies/acl",
    "sys/policies/acl/*",
    "sys/storage/raft/snapshot",
    "auth/*",
    "auth/approle/role/x",
    "auth/+/roles",
]
CAPABILITIES = [
    ("deny",),
    ("read",),
    ("list",),
    ("read", "list"),
    ("create", "read", "update", "delete", "list"),
    ("update",),
    ("sudo",),
    ("read", "deny"),
]


@pytest.fixture(autouse=True, scope="module")
def _tools() -> None:
    missing = [tool for tool in ("conftest", "yamllint") if shutil.which(tool) is None]
    if missing and not os.environ.get("CI"):
        pytest.skip(f"not installed: {', '.join(missing)}")
    assert not missing, f"cannot tell without {missing}"


def _block(path: str, capabilities: tuple[str, ...]) -> str:
    return f'path "{path}" {{\n  capabilities = {json.dumps(list(capabilities))}\n}}\n'


def _plan(*resources: dict) -> dict:
    return {"planned_values": {"root_module": {"resources": list(resources)}}}


def _policy(label: str, name: str, text: str, index: str = "") -> dict:
    address = f"vault_policy.{label}" + (f'["{index}"]' if index else "")
    return {
        "address": address,
        "type": "vault_policy",
        "name": label,
        "values": {"name": name, "policy": text},
    }


def test_each_grant_gets_the_verdict_of_the_older_check(tmp_path: Path) -> None:
    older: dict[str, bool] = {}
    for number, ((label, name), path, caps) in enumerate(product(ROLES, PATHS, CAPABILITIES)):
        text = _block(path, caps)
        if label == "ci_nonprod":
            denies = (
                "auth/approle/role/*",
                "kv/data/+/production/*",
                "kv/metadata/+/production/*",
                "sys/policies/*",
            )
            text += "".join(_block(deny, ("deny",)) for deny in denies if deny != path)
        file = tmp_path / f"{number:05}.json"
        file.write_text(json.dumps(_plan(_policy(label, name, text))), "utf-8")
        older[str(file)] = bool(
            validate_openbao_policy_least_privilege(name, text, "p", label, is_plan=True)
        )
    done = subprocess.run(
        ["conftest", "test", "--no-color", "--parser", "json", "--output", "json",
         "--policy", str(POLICY / "lib"), "--policy", str(POLICY / "stack" / "15-secrets_prod"),
         "--data", str(ROOT / "facts.yaml"), *older],
        capture_output=True, text=True, check=False,
    )  # fmt: skip
    assert done.returncode in (0, 1), done.stderr
    newer = {r["filename"]: bool(r.get("failures")) for r in json.loads(done.stdout)}
    assert sorted(newer) == sorted(older)
    assert any(older.values()) and not all(older.values())
    differ = [
        (json.loads(Path(f).read_text("utf-8")), older[f]) for f in older if older[f] != newer[f]
    ]
    assert not differ, f"{len(differ)} differ, the first: {differ[:5]}"


def _rendered_policies() -> list[dict]:
    """The policies that main.tf renders from names.json."""
    names = json.loads((ROOT / "names.json").read_text("utf-8"))
    source = (ROOT / STACK / "main.tf").read_text("utf-8")
    out = []
    blocks = re.findall(r'^resource "vault_policy" "(\w+)" \{\n(.*?)^\}', source, re.M | re.S)
    for label, body in blocks:
        heredocs = re.findall(r"<<-EOT\n(.*?)\n[ \t]*EOT\b", body, re.S)
        template = re.search(r'^\s*name\s*=\s*"([^"]+)"', body, re.M)[1]
        if label in ("prod_apps", "staging_apps"):
            env = {"prod_apps": "production", "staging_apps": "staging"}[label]
            grant, deny = heredocs
            for key, instance in names["instances"].items():
                if instance["env"] == env and instance["secret_paths"]:
                    paths = instance["secret_paths"].values()
                    text = "\n\n".join([*(grant.replace("${sp}", p) for p in paths), deny])
                    name = template.replace("${each.value.app}", instance["app"])
                    out.append((label, name, text, key))
            continue
        (text,) = heredocs
        keys = re.search(r"for_each\s*=\s*toset\(\[(.*?)\]\)", body)
        for key in re.findall(r'"([^"]+)"', keys[1]) if keys else [""]:
            name = template.replace("${each.key}", key)
            out.append((label, name, text.replace("${each.key}", key), key))
    rendered = []
    for label, name, text, key in out:
        text = text.replace("${vault_mount.kv.path}", "kv")
        text = text.replace("${vault_auth_backend.approle.path}", "approle")
        rendered.append(_policy(label, name, text, key))
    return rendered


def test_the_policies_of_the_stack_pass(tmp_path: Path) -> None:
    policies = _rendered_policies()
    labels = {p["name"] for p in policies}
    assert labels == {label for label, _ in ROLES if label != "other"}
    roles = []
    for policy in policies:
        name = policy["values"]["name"]
        values = {"role_name": name, "token_policies": [name], "token_type": "batch"}
        roles.append(
            {
                **policy,
                "address": policy["address"].replace(
                    "vault_policy", "vault_approle_auth_backend_role"
                ),
                "type": "vault_approle_auth_backend_role",
                "values": values,
            }
        )
    plan = _plan(*policies, *roles)
    assert verify_stack_plan(STACK, plan).errors == []
    path = tmp_path / "plan.json"
    path.write_text(json.dumps(plan), "utf-8")
    done = subprocess.run(
        ["bash", str(WRAPPER), "verify-formal-plan", STACK, str(path)],
        capture_output=True, text=True, check=False,
    )  # fmt: skip
    assert done.returncode == 0, done.stdout + done.stderr
