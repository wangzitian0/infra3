"""The priors the guard tests read their bounds from."""

from __future__ import annotations

from functools import cache
from pathlib import Path
from typing import Any

import yaml

ROOT = Path(__file__).resolve().parents[1]
# The file is moving from the first place to the second (#546). Exactly one may exist, so that
# no guard can read a stale copy.
PLACES = ("formal/pinned/priors.yaml", "lib/pinned/priors.yaml")


@cache
def priors() -> dict[str, Any]:
    [found] = [ROOT / place for place in PLACES if (ROOT / place).is_file()]
    return yaml.safe_load(found.read_text(encoding="utf-8"))
