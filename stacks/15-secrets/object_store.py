"""The account of one app in the object store, made with the store's own client `rc` (#579).

The key reaches the bucket of that app and nothing else. `rc` runs in the pinned image of the
store, so its version follows the server. Every secret travels over stdin: none is in an
argument, in the metadata of the container or in a file, and no output of `rc` is passed on,
because it repeats the secrets it is given.
"""

from __future__ import annotations

import io
import json
import subprocess
import zipfile
from datetime import UTC, datetime
from pathlib import Path
from urllib.parse import quote

import yaml
from bao import CannotTell

COMPOSE = Path(__file__).resolve().parents[2] / "services/rustfs/compose.yaml"
SCRIPT = (
    "IFS= read -r RC_HOST_store; export RC_HOST_store RC_CONFIG_DIR=/tmp/rc; "
    'command -v rc >/dev/null || exit 125; exec rc "$@"'
)
REFUSED, NOT_FOUND = 4, 5  # exit codes of rc
BUCKET_ACTIONS = ["s3:GetBucketLocation", "s3:ListBucket", "s3:ListBucketMultipartUploads"]
OBJECT_ACTIONS = [
    "s3:AbortMultipartUpload",
    "s3:DeleteObject",
    "s3:GetObject",
    "s3:ListMultipartUploadParts",
    "s3:PutObject",
]


def policy(bucket: str) -> dict:
    """One bucket and its objects. Creating or deleting a bucket is not in it."""
    arn = f"arn:aws:s3:::{bucket}"
    return {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": BUCKET_ACTIONS, "Resource": [arn]},
            {"Effect": "Allow", "Action": OBJECT_ACTIONS, "Resource": [f"{arn}/*"]},
        ],
    }


def comparable(document: dict) -> list[str]:
    """The statements without the order of their lists, which the store does not keep."""
    return sorted(
        json.dumps({k: sorted(v) if isinstance(v, list) else v for k, v in s.items()}, sort_keys=1)
        for s in document["Statement"]
    )


class Account:
    """The user, the policy of the same name and the bucket of one app in one environment."""

    def __init__(self, address: str, admin: tuple[str, str], name: str, bucket: str):
        self.address, self.admin, self.name, self.bucket = address, admin, name, bucket
        self.image = yaml.safe_load(COMPOSE.read_text("utf-8"))["services"]["s3"]["image"]

    def rc(self, *args: str, key=None, data: bytes = b"", allow=()) -> tuple[int, dict]:
        scheme, _, host = self.address.rstrip("/").partition("://")
        user, secret = (quote(part, safe="") for part in key or self.admin)
        command = ["docker", "run", "--rm", "-i", "--network", "host", "--entrypoint", "sh"]
        command += [self.image, "-c", SCRIPT, "rc", *args, "--json"]
        sent = f"{scheme}://{user}:{secret}@{host}\n".encode() + data
        step = f"object store: rc {' '.join(args[:3])}"
        try:
            done = subprocess.run(command, input=sent, capture_output=True, timeout=300)
            if done.returncode and done.returncode not in allow:
                raise CannotTell(f"{step} ended with {done.returncode}")
            return done.returncode, {} if done.returncode else json.loads(done.stdout)
        except (OSError, ValueError, subprocess.SubprocessError) as error:
            raise CannotTell(f"{step}: {type(error).__name__}") from None

    def look(self, secret: str | None) -> tuple[list[str], list[str]]:
        """What is missing, and what is there but not as it should be. `secret` is the stored one,
        None when the entry has no key yet. Nothing is changed."""
        _, listed = self.rc("ls", "store/")
        has_bucket = self.bucket in {item["key"].rstrip("/") for item in listed["items"]}
        no_user, user = self.rc("admin", "user", "info", "store", self.name, allow=(NOT_FOUND,))
        no_policy, held = self.rc("admin", "policy", "info", "store", self.name, allow=(NOT_FOUND,))
        missing = [] if has_bucket else ["bucket"]
        missing += ["policy"] if no_policy else []
        missing += ["account"] if no_user else []
        wrong = []
        wanted = comparable(policy(self.bucket))
        if not no_policy and comparable(held["policy"]["policy"]) != wanted:
            wrong.append("the policy is not the one of this app")
        if not no_user:
            if user.get("policies") != [self.name] or user.get("memberOf"):
                wrong.append("the account has other rights than its policy")
            if secret is None:
                wrong.append("the account exists and the entry does not hold its key")
            elif has_bucket:
                key = (self.name, secret)
                if self.rc("ls", f"store/{self.bucket}/", key=key, allow=(REFUSED,))[0]:
                    wrong.append("the store refuses the key of the entry")
        return missing, wrong

    def make(self, missing: list[str], secret: str) -> None:
        """Make what `look` found missing. The import refuses a name that exists, where
        `rc admin user add` would replace its secret."""
        if "bucket" in missing:
            self.rc("bucket", "create", f"store/{self.bucket}", "--ignore-existing")
        if {"policy", "account"} & set(missing):
            archive = self.archive(missing, secret)
            self.rc("admin", "iam", "import", "store", "--file", "-", "--yes", data=archive)
        if any(left := self.look(secret)):
            raise CannotTell(f"object store: still not right: {', '.join(left[0] + left[1])}")

    def archive(self, missing: list[str], secret: str) -> bytes:
        """The archive that `rc admin iam export` writes, holding only what is missing."""
        user = {self.name: {"secretKey": secret, "status": "enabled"}}
        now = datetime.now(UTC).isoformat()
        mapping = {self.name: {"policy": self.name, "updatedAt": now, "version": 1}}
        new_user = "account" in missing
        parts = {
            "policies": {self.name: policy(self.bucket)} if "policy" in missing else {},
            "users": user if new_user else {},
            "user_mappings": mapping if new_user else {},
            **dict.fromkeys(("groups", "svcaccts", "group_mappings", "stsuser_mappings"), {}),
        }
        files = {f"iam-assets/{part}.json": content for part, content in parts.items()}
        manifest = {"format": "rustfs-iam-archive", "version": 1, "entries": sorted(files)}
        packed = io.BytesIO()
        with zipfile.ZipFile(packed, "w") as archive:
            for path, content in {**files, "iam-assets/manifest.json": manifest}.items():
                archive.writestr(path, json.dumps(content))
        return packed.getvalue()
