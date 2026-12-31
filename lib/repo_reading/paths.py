"""Where the tests find the files that are not named in lib/ssot.py.

priors.yaml and modules.yaml stay under formal/pinned, where only the owner changes them, until
the older model is removed: that change moves them and edits these lines.
"""

from __future__ import annotations

from pathlib import Path

from lib.ssot import REPO_ROOT

CODEOWNERS_PATH = REPO_ROOT / ".github" / "CODEOWNERS"
CONFIRMED_PATH = REPO_ROOT / "formal" / "intent" / "confirmed.yaml"
MODULES_PATH = REPO_ROOT / "formal" / "pinned" / "modules.yaml"
PRIORS_PATH = REPO_ROOT / "formal" / "pinned" / "priors.yaml"
LIVE_FACTS_REL = Path("formal") / "pinned" / "live_facts.json"
EXPECTED_OWNER_HANDLE = "@wangzitian0"
