"""Stage 1 env-var graph: the vendored infra2-sdk contract (consumer truth of the To Do app).

`services/canary/` holds `env.manifest.json` and `sdk_shared_env.yaml` copied byte for byte from
the infra2-sdk tag in `sdk.lock`. The files decide which variables are sensitive (invariant I3),
and `services/` is not CODEOWNERS-locked, so their hashes are also pinned in the owner-locked
`formal/pinned/env_sdk_pin.yaml`: changing them is an owner decision. The tag is not pinned
there, so a version bump with unchanged files needs no law edit. The loader fails closed on a hash
mismatch with either file, on a lock tag that differs from `production.json apps.canary.version`,
and on a deleted directory while the pin exists or `production.json` pins the app. Base
dependencies only.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

from formal.model.parsers import load_yaml_text

__all__ = ["PIN_PATH", "SDK_DIR", "VENDORED_FILES", "SdkContract", "load_sdk_contract"]

SDK_DIR = "services/canary"
PIN_PATH = "formal/pinned/env_sdk_pin.yaml"
_SDK_FILES = ("env.manifest.json", "sdk_shared_env.yaml")
VENDORED_FILES = tuple(f"{SDK_DIR}/{name}" for name in _SDK_FILES)  # not text written here


@dataclass(frozen=True)
class SdkContract:
    """Consumer truth of the To Do app, read from the vendored infra2-sdk files."""

    tag: str
    fields: dict[str, dict[str, Any]]
    shared_sensitive: dict[str, bool]


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _read_json(path: Path) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None


def _pin_errors(root: Path, sdk_dir: Path) -> list[str]:
    """Compare the vendored bytes with the owner's pin; only a partial tree has no pin."""
    if not (root / PIN_PATH).parent.is_dir() and not (root / "facts.yaml").is_file():
        return []
    try:
        pin = dict(load_yaml_text((root / PIN_PATH).read_text(encoding="utf-8"))["sha256"])
    except (OSError, yaml.YAMLError, KeyError, TypeError, ValueError) as exc:
        return [f"{PIN_PATH} unreadable: {type(exc).__name__}"]
    return [
        f"{name} does not match the owner-locked {PIN_PATH}"
        for name in _SDK_FILES
        if not (sdk_dir / name).is_file() or _sha256(sdk_dir / name) != pin.get(name)
    ]


def load_sdk_contract(root: Path) -> tuple[SdkContract | None, list[str]]:
    """Load the vendored SDK contract; fail closed on a lock, hash, or pin mismatch."""
    d = root / SDK_DIR
    if not d.is_dir():
        pinned = _read_json(root / "production.json")
        has_app = isinstance(pinned, dict) and "canary" in (pinned.get("apps") or {})
        wanted = has_app or (root / PIN_PATH).is_file()
        return None, (["vendored SDK contract directory is missing"] if wanted else [])
    errs: list[str] = []
    try:
        lock = json.loads((d / "sdk.lock").read_text(encoding="utf-8"))
        tag, sums = str(lock["tag"]), dict(lock["sha256"])
    except (OSError, ValueError, KeyError, TypeError) as exc:
        return None, [f"sdk.lock unreadable: {exc}"]
    if set(sums) != set(_SDK_FILES):
        errs.append(f"sdk.lock must pin exactly {sorted(_SDK_FILES)}")
    for name in sorted(set(sums) & set(_SDK_FILES)):
        p = d / name
        if not p.is_file() or _sha256(p) != sums[name]:
            errs.append(f"{name} does not match its sdk.lock sha256")
    try:
        pinned = json.loads((root / "production.json").read_text(encoding="utf-8"))
        want = pinned["apps"]["canary"]["version"]
    except (OSError, ValueError, KeyError, TypeError):
        want = None
    if want != tag:
        errs.append(f"sdk.lock tag {tag!r} != production.json apps.canary.version {want!r}")
    errs.extend(_pin_errors(root, d))
    if errs:
        return None, errs
    try:
        manifest = json.loads((d / "env.manifest.json").read_text(encoding="utf-8"))
        fields = {str(f["env"]): dict(f) for f in manifest["fields"]}
        shared = load_yaml_text((d / "sdk_shared_env.yaml").read_text(encoding="utf-8"))
        if shared["schema_version"] != 3 or manifest["contract_version"] != 3:
            return None, ["SDK contract schema is not v3"]
        sens = {
            str(e["name"]): bool(e["sensitive"])
            for grp in shared["groups"].values()
            for e in grp
        }
    except (OSError, ValueError, KeyError, TypeError) as exc:
        return None, [f"vendored SDK files malformed: {exc}"]
    clash = sorted(n for n, f in fields.items() if n in sens and sens[n] != bool(f["sensitive"]))
    if clash:
        return None, [f"manifest and shared_env disagree on sensitivity of {clash}"]
    return SdkContract(tag, fields, sens), []
