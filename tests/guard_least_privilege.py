"""The allowlists for what an OpenBao policy, an AppRole and an Access policy may grant.

Everything not listed here is refused, and so is everything that cannot be read.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

import hcl2

from lib.repo_reading.hcl import hcl_unquote, load_hcl_file, walk_hcl_tokens

# --- OpenBao: stacks/15-secrets ----------------------------------------------------------------

READ = {"read", "list"}
KV_RW = {"create", "read", "update", "delete", "list"}
CAPS = KV_RW | {"patch", "sudo", "deny"}
CI_DENIES = {
    "sys/policies/*",
    "auth/approle/role/*",
    "kv/data/+/production/*",
    "kv/metadata/+/production/*",
}
APP_KV = r"kv/(?:data|metadata)/__app__/{}/.+"
# Per policy: its name, its grants as (path pattern, capabilities), and the role that holds it.
# The templates are read as __app__, __host__ and __env__.
POLICIES: dict[str, tuple[str, list[tuple[str, set[str]]]]] = {
    "ci_nonprod": (
        "infra3-ci-nonprod",
        [
            (r"kv/(?:data|metadata)/(?:[A-Za-z0-9_.-]+|\+)/staging/.+", KV_RW),
            (r"sys/mounts|sys/mounts/\*|sys/auth", READ),
        ],
    ),
    "staging_apps": ("infra3-staging-${each.value.app}", [(APP_KV.format("staging"), READ)]),
    "prod_apps": ("infra3-production-${each.value.app}", [(APP_KV.format("production"), READ)]),
    "openbao_snapshot": ("infra3-openbao-snapshot", [(r"sys/storage/raft/snapshot", {"read"})]),
    "snapshot_trigger": (
        "infra3-snapshot-trigger",
        [(r"kv/metadata/.+", READ), (r"sys/policies/acl|sys/policies/acl/\*", READ)],
    ),
    "prod_backups": (
        "infra3-backup-production-${each.key}",
        [(r"kv/data/backup/production/__host__", {"read"})],
    ),
    "ci_monitoring": (
        "infra3-ci-${each.key}-monitoring",
        [(r"kv/data/ci/__env__/monitoring", {"read"})],
    ),
}
EACH = {"staging_apps", "prod_apps", "prod_backups", "ci_monitoring"}
BATCH = {"openbao_snapshot", "snapshot_trigger", "prod_backups", "ci_monitoring"}
STATIC_SETS = {
    "prod_backups": {"dokploy00", "data00", "prod00"},
    "ci_monitoring": {"staging", "production"},
}
HEREDOC = re.compile(r"<<-?([A-Za-z_]\w*)\n(.*?)\n\s*\1", re.DOTALL)


def _policy_document(raw: Any, label: str) -> str | None:
    text = str(hcl_unquote(raw)).strip()
    whole = re.fullmatch(r"<<-?([A-Za-z_]\w*)\n(.*)\n\s*\1", text, re.DOTALL)
    if whole:
        text = whole[2]
    elif text.startswith("${") and text.endswith("}"):
        chunks = [m[2] for m in HEREDOC.finditer(text)]
        if not chunks or re.search(r"\bpath\b|[{}]", HEREDOC.sub("", text[2:-1])):
            return None
        text = "\n\n".join(chunks)
    each = {"prod_backups": "__host__", "ci_monitoring": "__env__"}.get(label)
    env = "production" if label == "prod_apps" else "staging"
    text = text.replace("${vault_mount.kv.path}", "kv")
    text = text.replace("${vault_auth_backend.approle.path}", "approle")
    text = text.replace("${sp}", f"__app__/{env}/secret")
    return text.replace("${each.key}", each) if each else text


def _grants(raw: Any, label: str) -> list[tuple[str, set[str]]] | None:
    document = _policy_document(raw, label)
    try:
        ast = hcl2.loads(document)
    except Exception:  # noqa: BLE001 - whatever cannot be read is refused
        return None
    if set(ast) - {"path", "__comments__"} or not ast.get("path"):
        return None
    found = []
    for block in ast["path"]:
        for raw_path, body in block.items():
            if raw_path.startswith("__"):
                continue
            path = str(hcl_unquote(raw_path))
            caps = body.get("capabilities")
            if set(body) - {"capabilities", "__comments__", "__is_block__"} or "\\" in path:
                return None
            if not isinstance(caps, list) or not caps:
                return None
            caps = {str(hcl_unquote(c)).lower() for c in caps}
            if not caps <= CAPS:
                return None
            found.append((path, caps))
    return found


def _policy_errors(label: str, body: dict) -> list[str]:
    name, allowed = POLICIES[label]
    if str(hcl_unquote(body.get("name"))) != name:
        return [f"policy {label} is named {body.get('name')}"]
    grants = _grants(body.get("policy"), label)
    if grants is None:
        return [f"policy {label} cannot be read"]
    errors = []
    for path, caps in grants:
        caps = caps - {"deny"}
        if caps and (
            ".." in path.split("/")
            or not any(re.fullmatch(p, path) and caps <= most for p, most in allowed)
        ):
            errors.append(f"policy {label} grants {sorted(caps)} on {path}")
    if label == "ci_nonprod":
        refused = {p for p, c in grants if c == {"deny"}} - {p for p, c in grants if c != {"deny"}}
        errors += [f"policy {label} no longer denies {p}" for p in sorted(CI_DENIES - refused)]
    return errors


def _role_errors(label: str, body: dict) -> list[str]:
    name = POLICIES[label][0]
    index = "[each.key]" if label in EACH else ""
    own = {f"${{vault_policy.{label}{index}.name}}", name}
    errors = []
    if str(hcl_unquote(body.get("role_name"))) != name:
        errors.append(f"role {label} is named {body.get('role_name')}")
    held = body.get("token_policies")
    if not isinstance(held, list) or len(held) != 1 or str(hcl_unquote(held[0])) not in own:
        errors.append(f"role {label} holds {held}")
    legacy = body.get("policies")
    if legacy is not None and not (
        isinstance(legacy, list) and {str(hcl_unquote(p)) for p in legacy} <= own
    ):
        errors.append(f"role {label} also holds {legacy}")
    if label in BATCH and str(hcl_unquote(body.get("token_type"))) != "batch":
        errors.append(f"role {label} does not issue batch tokens")
    return errors


def _static_set_errors(label: str, body: dict) -> list[str]:
    if label not in STATIC_SETS:
        return []
    text = str(body.get("for_each"))
    inner = re.fullmatch(r'\$\{toset\(\[\s*((?:"[\w-]+"\s*(?:,\s*|(?=\])))+)\]\)\}', text)
    if inner and set(re.findall(r'"([\w-]+)"', inner[1])) <= STATIC_SETS[label]:
        return []
    return [f"{label} is made for {text}"]


def _resources(path: Path) -> tuple[list[tuple[str, str, dict]], list[str]]:
    """(type, label, body) of every resource, and what cannot be read or is declared twice."""
    try:
        data = load_hcl_file(path)
    except ValueError as exc:
        return [], [str(exc)]
    rows = [
        (str(hcl_unquote(kind)), str(hcl_unquote(label)), body)
        for block in data.get("resource") or ()
        for kind, named in block.items()
        for label, body in named.items()
        if not label.startswith("__")
    ]
    keys = [(kind, label) for kind, label, _ in rows]
    return rows, [f"{k}.{n} is declared twice" for k, n in set(keys) if keys.count((k, n)) > 1]


def openbao_errors(root: Path) -> list[str]:
    errors: list[str] = []
    seen: set[tuple[str, str]] = set()
    kinds = frozenset({"vault_policy", "vault_approle_auth_backend_role"})
    for path in sorted((root / "stacks").rglob("*.tf")):
        parts = path.relative_to(root).parts
        if ".terraform" in parts:
            continue
        rows, unread = _resources(path)
        errors += [f"{path.name}: {e}" for e in unread]
        for kind, label, body in rows:
            if parts[1:3] != ("15-secrets", "prod"):
                if kind.startswith("vault_"):
                    errors.append(f"{path.name} declares {kind} outside the secrets stack")
                elif (
                    parts[1:3] == ("15-secrets", "nonprod")
                    and "production" in " ".join(walk_hcl_tokens(body)).lower()
                ):
                    errors.append(f"{path.name}:{label} names production")
            elif kind in kinds:
                if label not in POLICIES:
                    errors.append(f"{kind} {label} is not on the list")
                    continue
                seen.add((kind, label))
                judge = _policy_errors if kind == "vault_policy" else _role_errors
                errors += judge(label, body) + _static_set_errors(label, body)
    errors += [
        f"{kind} {label} is missing"
        for label in ("ci_nonprod", "staging_apps")
        for kind in sorted(kinds)
        if (kind, label) not in seen
    ]
    return errors


# --- Cloudflare Access --------------------------------------------------------------------------

VNC_PATH = "^/api2/json/nodes/[^/]+/(qemu|lxc)/[0-9]+/vncwebsocket$"
ACCESS_KINDS = frozenset(
    f"cloudflare_{zero}access_{what}"
    for zero in ("zero_trust_", "")
    for what in ("application", "policy")
)


def _objects(value: Any) -> list[dict] | None:
    """A literal list of objects, also one spread over `concat` and `? :`. Else None."""
    if value is None:
        return []
    if isinstance(value, dict):
        return [value]
    if isinstance(value, list):
        return value if all(isinstance(x, dict) for x in value) else None
    if not isinstance(value, str):
        return None
    text = value.strip()
    if text.startswith("${") and text.endswith("}"):
        text = text[2:-1].strip()
    found: list[dict] = []
    rest: list[str] = []
    square = curly = last = 0
    start = None
    quoted = escaped = False
    for i, char in enumerate(text):
        if quoted:
            escaped, quoted = char == "\\" and not escaped, char != '"' or escaped
        elif char == '"':
            quoted = True
        elif char in "{}":
            curly += 1 if char == "{" else -1
        elif char == "[" and not curly:
            if not square:
                start = i
                rest.append(text[last:i])
            square += 1
        elif char == "]" and not curly:
            square -= 1
            if not square and start is not None:
                try:
                    items = hcl2.loads("items = " + text[start : i + 1]).get("items")
                except Exception:  # noqa: BLE001
                    return None
                if not isinstance(items, list) or not all(isinstance(x, dict) for x in items):
                    return None
                found += items
                rest.append("__LIT__")
                last, start = i + 1, None
    residue = "".join(rest) + text[last:]
    if square or curly or quoted or "__LIT__" not in residue:
        return None
    previous = None
    while previous != residue:
        previous = residue
        residue = re.sub(
            r"(?:\([^()]*\)|[^,()?:\s][^,()?:]*)\s*\?\s*__LIT__\s*:\s*__LIT__", "__LIT__", residue
        )
        residue = re.sub(
            r"\bconcat\s*\(\s*(?:__LIT__\s*,\s*)*__LIT__\s*,?\s*\)", "__LIT__", residue
        )
    return found if residue.strip() == "__LIT__" else None


def _targets(body: dict) -> list[str]:
    """Every address of an application. One that is not a plain address is not a VNC path."""
    found: list[str] = []
    for key in ("domain", "path"):
        if body.get(key) is not None:
            value = body[key]
            found.append(str(hcl_unquote(value)) if isinstance(value, str) else "<other>")
    more = body.get("self_hosted_domains")
    if more is not None:
        listed = more if isinstance(more, list) else [None]
        found += [str(hcl_unquote(x)) if isinstance(x, str) else "<other>" for x in listed]
    destinations = body.get("destinations")
    if destinations is not None:
        for item in destinations if isinstance(destinations, list) else [None]:
            plain = isinstance(item, dict) and isinstance(item.get("uri"), str)
            if plain and not {k for k in item if not k.startswith("__")} - {"type", "uri"}:
                found.append(str(hcl_unquote(item["uri"])))
            else:
                found.append("<other>")
    return found


def access_policy_errors(where: str, kind: str, body: dict) -> list[str]:
    alone = kind.endswith("_policy")
    policies = [body] if alone else _objects(body.get("policies"))
    if not policies:
        return [f"{where} has policies that cannot be read"]
    targets = [] if alone else _targets(body)
    vnc_only = bool(targets) and all(t.endswith(VNC_PATH) for t in targets)
    errors = []
    for policy in policies:
        decision = str(hcl_unquote(policy.get("decision") or ""))
        include = _objects(policy.get("include"))
        if include is None:
            errors.append(f"{where} has an include that cannot be read")
            continue
        words = walk_hcl_tokens(include)
        open_to_all = (
            "0.0.0.0/0" in words
            or "::/0" in words
            or any(
                item.get(key) not in (None, False)
                for item in include
                for key in ("everyone", "any_valid_service_token")
            )
        )
        if decision == "bypass":
            if not vnc_only:
                errors.append(f"{where} bypasses the sign-in")
        elif decision in ("non_identity", "service_auth"):
            if (
                not include
                or open_to_all
                or any(i.get("service_token") in (None, False) for i in include)
            ):
                errors.append(f"{where} has a service policy without a service token")
        elif decision == "allow":
            if not include or open_to_all or not all(include):
                errors.append(f"{where} allows without naming anyone")
        else:
            errors.append(f"{where} has decision {decision!r}")
    return errors
