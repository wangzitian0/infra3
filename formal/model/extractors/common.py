"""Shared Stage 1 repo file walkers, CODEOWNERS parser, and R-025 ratio."""

from __future__ import annotations

import re
from pathlib import Path

from lib.repo_reading.files import (  # noqa: F401
    SCAN_TEXT_SUFFIXES,
    extract_glue_to_compose_ratio_facts,
    find_substring_hits,
    iter_repo_text_files,
    parse_codeowners,
)

_AUTHENTIK_RE = re.compile(r"authentik", re.IGNORECASE)


def find_authentik_hits(root: Path) -> list[str]:
    return [
        rel
        for rel, text in iter_repo_text_files(
            root,
            ("services", "modules", "stacks", "hosts", "scripts"),
            suffixes=SCAN_TEXT_SUFFIXES,
            extra_files=("facts.yaml",),
        )
        if _AUTHENTIK_RE.search(text)
    ]
