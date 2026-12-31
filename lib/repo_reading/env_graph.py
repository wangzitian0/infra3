"""The environment variables that the deployment passes and reads, from the repository alone.

Every boundary is a pair (producer set, consumer set) of variable names. B3 is what a workflow
step provides against the stack `variable` blocks (env_workflow.py). B4 and B5 are what a stack
delivers against what its module and compose files read (env_deploy.py). The consumer truth of
the To Do app is the vendored SDK manifest (env_sdk.py).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

from lib.repo_reading.env_deploy import add_b4_b5
from lib.repo_reading.env_sdk import load_sdk_contract
from lib.repo_reading.env_workflow import add_b3

_Edges = dict[str, dict[tuple[str, ...], str]]
# The first three are keyed (boundary, variable), the last two (variable,).
_KINDS = ("env_prod", "env_cons", "env_req", "env_sens", "env_plain")


@dataclass
class EnvGraph:
    boundaries: set[str] = field(default_factory=set)
    edges: _Edges = field(default_factory=lambda: {k: {} for k in _KINDS})
    errors: list[tuple[str, str, str]] = field(default_factory=list)  # (law, gate, message)

    def add(self, kind: str, key: tuple[str, ...], reason: str) -> None:
        self.edges[kind].setdefault(key, reason)


def build_env_graph(root: Path) -> EnvGraph:
    """Extract the SDK consumer facts and the B3, B4 and B5 boundaries from `root`."""
    g = EnvGraph()
    sdk, sdk_errs = load_sdk_contract(root)
    g.errors.extend(("R-015", "V-M2-01", f"sdk_contract:{e}") for e in sdk_errs)
    if sdk is not None:
        for name, f in sdk.fields.items():
            if f.get("sensitive"):
                g.add("env_sens", (name,), f"manifest:{sdk.tag}")
        for name, sensitive in sdk.shared_sensitive.items():
            if sensitive:
                g.add("env_sens", (name,), f"shared_env:{sdk.tag}")
    if not (root / ".github" / "workflows").is_dir():
        if (root / "stacks").is_dir():  # nothing below is extracted: that must not pass
            g.errors.append(("R-013", "V-M2-05", "workflow:missing_workflows_directory"))
        return g
    add_b3(g, root)
    add_b4_b5(g, root)
    return g
