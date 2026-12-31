"""The workflows of the repository."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

import yaml

from lib.ssot import load_yaml_text

_LOCAL_WORKFLOW_RE = re.compile(r"\./\.github/workflows/[\w.-]+\.ya?ml")


def local_workflow(root: Path, uses: object) -> dict[str, Any] | None:
    """The workflow that a job's `uses: ./.github/workflows/<file>` calls, else None.

    A called workflow runs on its caller's events, so what its jobs read and run counts for the
    calling job.
    """
    path = str(uses or "")
    if not _LOCAL_WORKFLOW_RE.fullmatch(path) or not (root / path).is_file():
        return None
    try:
        doc = load_yaml_text((root / path).read_text(encoding="utf-8"))
    except yaml.YAMLError:
        return None
    on = doc.get("on", doc.get(True)) if isinstance(doc, dict) else None
    return doc if isinstance(on, dict) and "workflow_call" in on else None
