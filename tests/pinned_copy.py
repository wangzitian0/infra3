"""A copy of the tree has no git, so R-020 reads its compose as the commit production runs.

On main, staging may carry a newer canary than production. A test that starts from a clean
copy gives the copy what production pins.
"""

import json
import re
from pathlib import Path

CANARY_IMAGE = r"infra2-canary-todo:(v[0-9.]+)@(sha256:[0-9a-f]{64})"


def pin_canary_to_production(tree: Path) -> tuple[str, str]:
    """Rewrite the canary of `tree` to what its production.json pins; return tag and digest."""
    app = json.loads((tree / "production.json").read_text(encoding="utf-8"))["apps"]["canary"]
    tag, digest = app["version"], app["images"]["app"]
    compose = tree / "services" / "canary" / "compose.yaml"
    old_tag, old_digest = re.search(CANARY_IMAGE, compose.read_text(encoding="utf-8")).groups()
    for path in (compose, tree / "stacks" / "30-apps" / "staging" / "variables.tf"):
        if path.is_file():
            text = path.read_text(encoding="utf-8")
            text = text.replace(old_tag, tag).replace(old_digest, digest)
            path.write_text(text, encoding="utf-8")
    return tag, digest
