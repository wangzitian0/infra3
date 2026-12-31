"""Isolation that the repository itself has to keep: scripts, stacks, workflows, compose (#496).

Each test reads the real files, then breaks a copy of them and expects a finding. They read what
the code declares. What a provider or a host really grants is not shown here.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
from collections.abc import Callable, Iterator
from datetime import UTC, date, datetime
from pathlib import Path
from typing import Any

from lib.repo_reading.files import find_substring_hits
from lib.repo_reading.hcl import (
    extract_hcl_resources,
    hcl_unquote,
    load_hcl_file,
    walk_hcl_tokens,
)
from lib.repo_reading.inventory import OUT_OF_POOL_HOSTS
from lib.ssot import REPO_ROOT, get_internal_domain, load_facts, load_yaml_text
from tests.guard_least_privilege import (
    ACCESS_KINDS,
    VNC_PATH,
    access_policy_errors,
    openbao_errors,
)

SECRETS_TF = "stacks/15-secrets/prod/main.tf"
FOUNDATION = "stacks/00-foundation"
BASE = "stacks/10-base"
IAC = ".github/workflows/iac.yml"
LIVE_KEYS = "formal/pinned/live_env_keys.json"

Check = Callable[[Path], list[str]]


def _copy(tmp_path: Path, *parts: str) -> Path:
    tree = tmp_path / str(len(list(tmp_path.iterdir())))
    for part in parts:
        source, target = REPO_ROOT / part, tree / part
        target.parent.mkdir(parents=True, exist_ok=True)
        if source.is_dir():
            ignore = shutil.ignore_patterns(".terraform", "__pycache__")
            shutil.copytree(source, target, ignore=ignore)
        else:
            shutil.copy2(source, target)
    return tree


def _findings(
    check: Check, tmp_path: Path, parts: tuple[str, ...], *breaks: tuple[str, str, str]
) -> None:
    """The repository passes, an unchanged copy passes, and every broken copy does not.

    A break is (file, text to find, text to put there). An empty text to find appends.
    """
    assert check(REPO_ROOT) == []
    assert check(_copy(tmp_path, *parts)) == []
    for rel, old, new in breaks:
        tree = _copy(tmp_path, *parts)
        path = tree / rel
        text = path.read_text(encoding="utf-8") if path.exists() else ""
        assert not old or old in text, f"{rel} has no {old!r} to break"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text.replace(old, new, 1) if old else text + new, encoding="utf-8")
        assert check(tree), f"not found: {rel}: {old!r} -> {new!r}"


def _tf_files(root: Path, *dirs: str) -> list[Path]:
    files = [
        p for d in dirs for p in sorted((root / d).rglob("*.tf")) if ".terraform" not in p.parts
    ]
    assert files, f"no .tf file under {dirs}"
    return files


def _blocks(path: Path, section: str) -> Iterator[tuple[str, str, dict]]:
    """(type, label, body) of every `resource` block, or ("", type, body) of a `provider`."""
    for block in load_hcl_file(path).get(section) or ():
        for kind, named in block.items():
            if section == "provider":
                yield "", str(hcl_unquote(kind)), named
                continue
            for label, body in named.items():
                if not label.startswith("__"):
                    yield str(hcl_unquote(kind)), str(hcl_unquote(label)), body


def _locals(root: Path, stack: str) -> dict[str, Any]:
    found: dict[str, Any] = {}
    for path in _tf_files(root, stack):
        for block in load_hcl_file(path).get("locals") or ():
            found |= block
    return found


def _workflows(root: Path) -> dict[str, dict]:
    files = sorted((root / ".github" / "workflows").glob("*.y*ml"))
    assert files, "no workflow was read"
    return {p.name: load_yaml_text(p.read_text(encoding="utf-8")) for p in files}


# --- R-001 ------------------------------------------------------------------------------------

BOT_PATHS = ("hosts/ubuntu102", "hosts/common", "scripts")
# Production and agent vaults, the private development checkout, and the shared browser's port.
BOT_FORBIDDEN = (
    "wangzitian0/dev_env",
    "op://infra3-worker/",
    "op://infra3-prod/",
    "op://infra3-staging/",
    ":9222",
)


def _bot_refs(root: Path) -> list[str]:
    assert (root / "hosts" / "ubuntu102" / "playbook.yml").is_file()
    return find_substring_hits(root, BOT_PATHS, BOT_FORBIDDEN)


def test_bot_no_ai_or_prod_vault_and_no_ops_shared_chrome(tmp_path: Path) -> None:
    playbook = "hosts/ubuntu102/playbook.yml"
    _findings(
        _bot_refs,
        tmp_path,
        BOT_PATHS,
        (playbook, "", "\n# op://infra3-prod/item/field\n"),
        ("hosts/common/tasks.yml", "", "\n# http://ops00:9222/json\n"),
        ("scripts/bootstrap_bot_os.sh", "", "\ngit clone https://github.com/wangzitian0/dev_env\n"),
    )


# --- R-005 ------------------------------------------------------------------------------------

HOST_TOKENS = (*sorted(OUT_OF_POOL_HOSTS), "Sys.Modify", "Perm.Modify")
# Host network, host and datacenter firewall, and the tailnet: none of these is IaC.
OUTSIDE_IAC = re.compile(
    r"^(tailscale(_|$)|proxmox_(virtual_environment_)?(network_|node_firewall|cluster_firewall))"
)
GUEST_FIREWALL = re.compile(
    r"^proxmox_(virtual_environment_)?firewall_(rules|ipset|alias|options)$"
)


def _host_refs(root: Path) -> list[str]:
    found = []
    for path in _tf_files(root, FOUNDATION):
        words = "\n".join(walk_hcl_tokens(load_hcl_file(path)))
        found += [
            f"{path.name} names {token}"
            for token in HOST_TOKENS
            if re.search(rf"\b{re.escape(token)}\b", words)
        ]
    return found


def test_rescue_outside_iac(tmp_path: Path) -> None:
    main = f"{FOUNDATION}/extra.tf"
    _findings(
        _host_refs,
        tmp_path,
        (FOUNDATION,),
        (main, "", 'resource "proxmox_virtual_environment_role" "x" {\n  p = ["Sys.Modify"]\n}\n'),
        (main, "", 'locals {\n  target = "pve_host"\n}\n'),
    )


def _rescue_reach(root: Path) -> list[str]:
    found = []
    for path in _tf_files(root, "stacks", "modules"):
        for section in ("resource", "provider"):
            for kind, label, body in _blocks(path, section):
                name = kind or label
                unbound = GUEST_FIREWALL.match(name) and all(
                    body.get(key) in (None, "null") for key in ("vm_id", "container_id")
                )
                if OUTSIDE_IAC.match(name) or (section == "resource" and unbound):
                    found.append(f"{path.name} declares {name} {label}")
    return found


def test_iac_declares_no_rescue_reach(tmp_path: Path) -> None:
    extra = f"{BASE}/extra.tf"
    _findings(
        _rescue_reach,
        tmp_path,
        ("stacks", "modules"),
        (extra, "", 'resource "tailscale_acl" "x" {\n  acl = "{}"\n}\n'),
        (extra, "", 'provider "tailscale" {\n  api_key = "x"\n}\n'),
        (extra, "", 'resource "proxmox_virtual_environment_firewall_rules" "x" {\n  a = 1\n}\n'),
        (extra, "", 'resource "proxmox_virtual_environment_network_linux_bridge" "x" {}\n'),
    )


# --- R-008 ------------------------------------------------------------------------------------

ACCESS_APP = re.compile(r"^cloudflare_(zero_trust_)?access_(application|policy)$")
# Every selector in use. An address range or a whole mail domain would be another.
ACCESS_WORDS = {"name", "decision", "precedence", "include", "service_token", "token_id", "email"}


def _keys_and_text(node: Any) -> tuple[set[str], str]:
    """The object keys of a parsed value, also of those inside an expression, and its text."""
    keys: set[str] = set()
    if isinstance(node, dict):
        text = ""
        for key, value in node.items():
            if not str(key).startswith("__"):
                inner, shown = _keys_and_text(value)
                keys |= {str(hcl_unquote(key))} | inner
                text += f"{hcl_unquote(key)} = {shown}"
        return keys, text
    if isinstance(node, list):
        parts = [_keys_and_text(item) for item in node]
        return set().union(*(k for k, _ in parts)), "".join(t for _, t in parts)
    if str(node).startswith("${"):
        keys = set(re.findall(r'"?([A-Za-z_]+)"?\s*=(?!=)', str(node)))
    return keys, f"{node}\n"


def _access_bypass(root: Path) -> list[str]:
    found: list[str] = []
    judged = 0
    for path in _tf_files(root, "stacks"):
        rows, duplicates, unread = extract_hcl_resources(path, ACCESS_KINDS)
        found += [f"{path.name}: {e}" for e in (*duplicates, unread) if e]
        for kind, raw_label, body in rows:
            judged += 1
            where = f"{path.name}:{hcl_unquote(raw_label)}"
            found += access_policy_errors(where, str(hcl_unquote(kind)), body)
            alone = str(kind).strip('"').endswith("_policy")
            node = {k: body.get(k) for k in ("include", "decision")} if alone else None
            keys, text = _keys_and_text(node if alone else body.get("policies"))
            if keys - ACCESS_WORDS:
                found.append(f"{where} admits by {sorted(keys - ACCESS_WORDS)}")
            # A service policy admits a service token, never a mail address without a sign-in.
            for part in re.split(r"\bdecision\s*=", text)[1:]:
                if part.lstrip(' "').startswith("non_identity"):
                    if re.search(r"\bemail\s*=", part.split("name = ")[0]):
                        found.append(f"{where} has a service policy for a mail address")
    return found if judged else ["no Access application was read"]


def test_no_bypass_outside_vnc_ws(tmp_path: Path) -> None:
    base, foundation = f"{BASE}/cloudflare.tf", f"{FOUNDATION}/cloudflare.tf"
    _findings(
        _access_bypass,
        tmp_path,
        (BASE, FOUNDATION),
        (base, 'decision   = "non_identity"', 'decision   = "bypass"'),
        (base, 'decision   = "allow"', "decision   = var.decision"),
        (foundation, 'decision   = "allow"', 'decision   = "bypass"'),
        (base, "email = {\n            email = var.ai_email\n          }", "everyone = {}"),
        (foundation, "service_token = {", "any_valid_service_token = {"),
        (
            base,
            "",
            'resource "cloudflare_zero_trust_access_policy" "e" {\n'
            '  decision = "allow"\n  include  = []\n}\n',
        ),
        (
            base,
            "",
            'resource "cloudflare_zero_trust_access_policy" "o" {\n'
            '  decision = "allow"\n  include  = [{}]\n}\n',
        ),
        (
            base,
            "",
            'resource "cloudflare_zero_trust_access_policy" "u" {\n'
            '  decision = "allow"\n  include  = concat(var.extra, [{ email = {} }])\n}\n',
        ),
        (
            base,
            "",
            'resource "cloudflare_zero_trust_access_policy" "r" {\n'
            '  decision = "allow"\n  include  = var.x\n}\n',
        ),
        (
            base,
            "",
            'resource "cloudflare_zero_trust_access_policy" "y" {\n  decision = "allow"\n}\n',
        ),
        (
            base,
            "",
            'resource "cloudflare_zero_trust_access_application" "z" {\n'
            '  domain   = "x.example${local.vnc}"\n'
            '  policies = concat(var.extra, [{ decision = "allow", include = [{ email = {} }] }])\n'
            "}\n",
        ),
        (
            base,
            "",
            'resource "cloudflare_zero_trust_access_application" "v" {\n'
            f'  domain              = "x.example{VNC_PATH}"\n'
            '  self_hosted_domains = ["x.example"]\n'
            '  policies = [{ decision = "bypass", include = [{ email = {} }] }]\n}\n',
        ),
        (
            base,
            "",
            'resource "cloudflare_zero_trust_access_application" "w" {\n'
            f'  destinations = [{{ uri = "x.example{VNC_PATH}" }}, {{ cidr = "10.0.0.0/8" }}]\n'
            '  policies     = [{ decision = "bypass", include = [{ email = {} }] }]\n}\n',
        ),
        (
            base,
            "",
            'resource "cloudflare_zero_trust_access_policy" "x" {\n'
            '  decision = "allow"\n  include  = [{ everyone = {} }]\n}\n',
        ),
    )


# --- R-011: what staging and CI can reach -------------------------------------------------------


def _staging_console_reach(root: Path) -> list[str]:
    found = []
    for stack, name in ((FOUNDATION, "access_apps"), (BASE, "tcp_access_apps")):
        apps = _locals(root, stack).get(name) or {}
        production = {k: v for k, v in apps.items() if "dokploy" in k and "staging" not in k}
        if not production:
            found.append(f"{name} has no production console")
        found += [
            f"{name}.{key} admits the staging token"
            for key, app in production.items()
            if app.get("allow_ci_staging") is not False
        ]
        for path in _tf_files(root, stack):
            for kind, label, body in _blocks(path, "resource"):
                if not ACCESS_APP.match(kind):
                    continue
                text = _keys_and_text(body.get("policies"))[1]
                token = r"(?:var\.ci_staging_service_token_id|\S*\.ci_staging\.id)\b"
                switch = r"each\.value\.allow_ci_staging\s*\?\s*\[\{\s*"
                guarded = switch + rf"service_token = \{{\s*token_id = {token}"
                if len(re.findall(token, text)) != len(re.findall(guarded, text)):
                    found.append(f"{label} hands the staging token a way in without the switch")
    return found


CONSOLE_HOSTS = ("dokploy", "dokploy-tcp")
# Prints 200, so admits, for the host in ADMITS, and 403 for every other host or without keys.
CURL = """curl() {
  local keys='*CF-Access-Client-Id: x*CF-Access-Client-Secret: x*'
  [[ "$*" == $keys ]] || { printf 200; return; }
  [[ "$*" == *"://$ADMITS."* ]] && printf 200 || printf 403
}
"""


def _no_refusal_probe(root: Path) -> list[str]:
    """The staging job fails when either production console host lets its token in."""
    steps = _workflows(root)["iac.yml"]["jobs"]["staging"]["steps"]
    probes = [s for s in steps if "dokploy.${domain}" in s.get("run", "")]
    for step in probes:
        if {"if", "continue-on-error"} & set(step):
            continue
        outcomes = []
        for admits in (*CONSOLE_HOSTS, "none"):
            env = {**os.environ, "CF_ACCESS_CLIENT_ID": "x", "CF_ACCESS_CLIENT_SECRET": "x"}
            done = subprocess.run(
                ["bash", "-c", CURL + step["run"]],
                cwd=root,
                env={**env, "ADMITS": admits},
                capture_output=True,
                check=False,
            )
            outcomes.append(done.returncode == 0)
        if outcomes == [False, False, True]:
            return []
    return ["no staging step proves that production refuses the staging token"]


def _staging_to_production(root: Path) -> list[str]:
    found = openbao_errors(root)
    wanted = 'inst.env == "staging"'
    if wanted not in str(_locals(root, "stacks/15-secrets/prod").get("staging_instances")):
        found.append("staging_instances no longer selects staging")
    return found + _staging_console_reach(root) + _no_refusal_probe(root)


def test_staging_no_prod_vault_or_dk(tmp_path: Path) -> None:
    staging_grant = 'path "${vault_mount.kv.path}/metadata/+/staging/*" {'
    _findings(
        _staging_to_production,
        tmp_path,
        ("stacks", "names.json", ".github/workflows"),
        (SECRETS_TF, staging_grant, 'path "${vault_mount.kv.path}/metadata/*" {'),
        (SECRETS_TF, staging_grant, 'path "sys/policies/acl/*" {'),
        (SECRETS_TF, "vault_policy.ci_nonprod.name]", "vault_policy.openbao_snapshot.name]"),
        (SECRETS_TF, "", 'resource "vault_policy" "extra" {\n  name = "x"\n}\n'),
        (
            SECRETS_TF,
            "",
            'resource "vault_approle_auth_backend_role" "x" {\n'
            '  token_policies = [vault_policy.prod_apps["a"].name]\n}\n',
        ),
        (
            SECRETS_TF,
            "token_policies = [vault_policy.ci_nonprod.name]",
            "token_policies = [vault_policy.ci_nonprod.name]\n"
            "  policies       = [vault_policy.prod_apps.name]",
        ),
        *(
            (
                SECRETS_TF,
                staging_grant,
                f'path "{path}" {{ capabilities = [{caps}] }}\n{staging_grant}',
            )
            for path, caps in (
                ("auth/approle/role/infra3-production-app/secret-id", '"update"'),
                ("sys/storage/raft/snapshot", '"read"'),
                ("kv/data/backup/+/*", '"read"'),
                ("auth/token/create", '"update"'),
                ("sys/mounts/*", '"update"'),
            )
        ),
        (SECRETS_TF, 'path "sys/policies/*"', 'path "sys/unused/*"'),
        (IAC, "dokploy-tcp.${domain}", "other.${domain}"),
        (SECRETS_TF, 'inst.env == "staging"', 'inst.env != "preview"'),
        (f"{FOUNDATION}/locals.tf", "allow_ci_staging    = false", "allow_ci_staging    = true"),
        (f"{BASE}/locals.tf", "allow_ci_staging    = false", "allow_ci_staging    = true"),
        (f"{BASE}/cloudflare.tf", "each.value.allow_ci_staging ? [", "true ? ["),
        (IAC, "302|403)", "200|302|403)"),
        (IAC, "name: Verify Cloudflare Access rejects", "if: false\n        name: Verify"),
    )


# --- R-012 ------------------------------------------------------------------------------------


def _internal_names_in_public_dns(root: Path) -> list[str]:
    internal = get_internal_domain(load_facts(root / "facts.yaml"))
    markers = (f".{internal}", "local.internal_domain", ".in.")
    found: list[str] = []
    records = 0

    def judge(node: Any, where: str, in_record: bool) -> None:
        nonlocal records
        if isinstance(node, list):
            for item in node:
                judge(item, where, in_record)
        if not isinstance(node, dict):
            return
        for key, value in node.items():
            word = str(hcl_unquote(key))
            if word == "hostname" or (in_record and word == "name"):
                records += 1
                text = " ".join(walk_hcl_tokens(value))
                if any(m in text for m in markers):
                    found.append(f"{where} publishes {text}")
            elif word != "__comments__":
                judge(value, where, in_record)

    for path in _tf_files(root, "stacks"):
        for kind, label, body in _blocks(path, "resource"):
            if kind == "cloudflare_dns_record":
                judge(body, f"{path.name}:{label}", True)
            elif kind == "cloudflare_zero_trust_tunnel_cloudflared_config":
                judge(body, f"{path.name}:{label}", False)
        judge(load_hcl_file(path).get("locals") or [], path.name, False)
    # The records of the apps are made from these names.
    names = json.loads((root / "names.json").read_text(encoding="utf-8"))
    public = [
        host
        for spec in [*names["shared"].values(), *names["instances"].values()]
        for host in (spec.get("public_host"), spec.get("ingest_host"), spec.get("domain"))
        if host
    ]
    found += [
        f"names.json publishes {h}" for h in public if h == internal or h.endswith(f".{internal}")
    ]
    return found if records and public else ["no public name was read"]


def test_internal_dns_zero_public(tmp_path: Path) -> None:
    extra = f"{BASE}/extra.tf"
    record = 'resource "cloudflare_dns_record" "x" {\n  name = "bao.${local.internal_domain}"\n}\n'
    _findings(
        _internal_names_in_public_dns,
        tmp_path,
        ("stacks", "names.json", "facts.yaml"),
        (extra, "", record),
        (extra, "", 'locals {\n  x = { hostname = "bao.in.zitian.party" }\n}\n'),
        ("names.json", '"public_host": "', '"public_host": "x.in.zitian.party", "was": "'),
    )


# --- R-013 ------------------------------------------------------------------------------------


def _secrets_on_disk(root: Path) -> list[str]:
    found: list[str] = []
    mounts = 0
    files = sorted((root / "services").rglob("compose*.y*ml"))
    for path in files:
        doc = load_yaml_text(path.read_text(encoding="utf-8"))
        volumes = doc.get("volumes") or {}
        for name, service in doc["services"].items():
            for mount in service.get("volumes") or ():
                if isinstance(mount, str):
                    source, _, target = mount.partition(":")
                    target = target.split(":")[0]
                else:
                    source, target = mount.get("source"), mount.get("target", "")
                    if mount.get("type", "volume") != "volume":
                        source = None
                if "secrets" not in target:
                    continue
                mounts += 1
                options = (volumes.get(source) or {}).get("driver_opts") or {}
                in_memory = options.get("type") == "tmpfs" == options.get("device")
                if not in_memory:
                    found.append(f"{path.parent.name}:{name} keeps {target} on disk")
    return found if mounts else ["no secret mount was read"]


def test_secrets_tmpfs_only(tmp_path: Path) -> None:
    compose = "services/canary/compose.yaml"
    memory = "type: tmpfs\n      device: tmpfs"
    deep = 'services:\n  a:\n    volumes: ["./x:/secrets"]\n'
    _findings(
        _secrets_on_disk,
        tmp_path,
        ("services",),
        (compose, memory, "type: none\n      device: /srv/secrets"),
        (compose, "- secrets:/secrets", "- /srv/infra3/secrets:/secrets"),
        ("services/otlp/compose.yaml", '"secrets:/secrets"', '"./x:/secrets"'),
        ("services/otlp/more/compose.yml", "", deep),
    )


SECRET_REF = re.compile(r"\bsecrets(?:\.|\[\s*')([A-Za-z_]\w*)", re.IGNORECASE)
# A recorded reading counts for this long, and never before it was taken.
# `scripts/probe_live_facts.py` takes a new one.
MAX_VALID_DAYS = 30


def _stale(observed_on: str) -> list[str]:
    age = (datetime.now(UTC).date() - date.fromisoformat(observed_on)).days
    if 0 <= age <= MAX_VALID_DAYS:
        return []
    return [f"the reading of {observed_on} is {age} days old: take a new one"]


def _secrets_without_a_supplier(root: Path) -> list[str]:
    """A job reads a secret that its environment was last seen not to hold.

    The names per environment are a recorded reading of GitHub, not a live one.
    """
    reading = json.loads((root / LIVE_KEYS).read_text(encoding="utf-8"))
    held = reading["github_environment_secrets"]
    found = _stale(reading["observed_on"])
    references = 0
    for file, workflow in _workflows(root).items():
        outside = json.dumps({k: v for k, v in workflow.items() if k != "jobs"}, default=str)
        found += [f"{file} reads {n} outside a job" for n in SECRET_REF.findall(outside)]
        for name, job in workflow["jobs"].items():
            text = json.dumps(job)
            if re.search(r"toJSON\(\s*secrets|secrets\[\s*[^'\s]", text):
                found.append(f"{file}:{name} reads secrets that it does not name")
            environment = job.get("environment")
            if isinstance(environment, dict):
                environment = environment.get("name")
            wanted = set(SECRET_REF.findall(text)) - {"GITHUB_TOKEN"}
            references += len(wanted)
            found += [
                f"{file}:{name} reads {key}, which {environment or 'no environment'} does not hold"
                for key in sorted(wanted - set(held.get(environment) or ()))
            ]
    return found if references else ["no secret reference was read"]


def test_env_required_is_provided(tmp_path: Path) -> None:
    _findings(
        _secrets_without_a_supplier,
        tmp_path,
        (".github/workflows", LIVE_KEYS),
        (IAC, "secrets.STAGING_CANARY_ROLE_ID", "secrets.STAGING_NEW_ROLE_ID"),
        (IAC, "environment: staging\n", "\n"),
        (LIVE_KEYS, '"WATCHDOG_REPORT_CONFIG_JSON"', '"OTHER"'),
        (LIVE_KEYS, '"observed_on": "', '"observed_on": "2000-01-01", "was": "'),
        (LIVE_KEYS, '"observed_on": "', '"observed_on": "2999-01-01", "was": "'),
    )


# --- R-018 ------------------------------------------------------------------------------------

# A key that would let a job into a host, the hypervisor or the rescue layer.
HOST_KEY = re.compile(
    r"SSH|PVE|PROXMOX|TAILSCALE|TS_AUTH|RESCUE|ROOT_PASS|PRIVATE_KEY", re.IGNORECASE
)


def _ci_holds_host_keys(root: Path) -> list[str]:
    reading = json.loads((root / LIVE_KEYS).read_text(encoding="utf-8"))
    held = reading["github_environment_secrets"]
    names = {key for keys in held.values() for key in keys}
    for path in sorted((root / ".github").rglob("*.y*ml")):
        names |= set(SECRET_REF.findall(path.read_text(encoding="utf-8")))
    assert names, "no secret name was read"
    found = sorted(f"CI holds {name}" for name in names if HOST_KEY.search(name))
    return _stale(reading["observed_on"]) + found


def test_main_merge_no_prod_mutation(tmp_path: Path) -> None:
    """The part that the merge and host-follow tests of R-018 do not hold: CI has no host key."""
    _findings(
        _ci_holds_host_keys,
        tmp_path,
        (".github", LIVE_KEYS),
        (IAC, "secrets.OPENBAO_TOKEN", "secrets.PVE_API_TOKEN"),
        (LIVE_KEYS, '"OPENBAO_TOKEN"', '"HOST_SSH_PRIVATE_KEY"'),
        (IAC, "secrets.OPENBAO_TOKEN", "secrets.TF_VAR_pve_api_token"),
        (IAC, "secrets.OPENBAO_TOKEN", "Secrets.pve_token"),
        (LIVE_KEYS, '"observed_on": "', '"observed_on": "2000-01-01", "was": "'),
    )
