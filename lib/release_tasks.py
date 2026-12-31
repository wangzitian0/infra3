"""Release-train Hook(env, event, phase) -> Task[] contract (MOD-04 / MOD-06)."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Literal

TrainEnv = Literal["preview", "staging", "production"]
TrainEvent = Literal["deploy", "benchmark", "audit", "reset"]
TrainPhase = Literal["pre", "op", "post"]
HookKey = tuple[TrainEnv, TrainEvent, TrainPhase]

@dataclass(frozen=True)
class ReleaseTask:
    """Reusable timing-decoupled verification or lifecycle task (MOD-04 / MOD-06)."""

    name: str
    owner: Literal["MOD-04", "MOD-06"]
    writes: bool
    needs_dataset: bool
    timeout_sec: int


RELEASE_TASKS: dict[str, ReleaseTask] = {
    "health_probe": ReleaseTask(
        "health_probe", "MOD-06", writes=False, needs_dataset=False, timeout_sec=60
    ),
    "schema_check": ReleaseTask(
        "schema_check", "MOD-06", writes=False, needs_dataset=False, timeout_sec=120
    ),
    "stack_converge": ReleaseTask(
        "stack_converge", "MOD-04", writes=True, needs_dataset=False, timeout_sec=600
    ),
    "app_verify": ReleaseTask(
        "app_verify", "MOD-06", writes=True, needs_dataset=False, timeout_sec=300
    ),
    "app_benchmark": ReleaseTask(
        "app_benchmark", "MOD-06", writes=True, needs_dataset=True, timeout_sec=600
    ),
    "readonly_smoke": ReleaseTask(
        "readonly_smoke", "MOD-06", writes=False, needs_dataset=False, timeout_sec=120
    ),
    "staging_seed_reset": ReleaseTask(
        "staging_seed_reset", "MOD-04", writes=True, needs_dataset=False, timeout_sec=300
    ),
}

RELEASE_TRAIN_HOOKS: dict[HookKey, tuple[str, ...]] = {
    ("preview", "deploy", "pre"): ("schema_check",),
    ("preview", "deploy", "op"): ("stack_converge",),
    ("preview", "deploy", "post"): ("health_probe", "app_verify"),
    ("staging", "deploy", "pre"): ("schema_check",),
    ("staging", "deploy", "op"): ("stack_converge",),
    ("staging", "deploy", "post"): ("health_probe", "app_verify"),
    ("staging", "benchmark", "op"): ("app_benchmark",),
    ("staging", "reset", "op"): ("staging_seed_reset",),
    ("production", "deploy", "pre"): ("schema_check",),
    ("production", "deploy", "op"): ("stack_converge",),
    ("production", "deploy", "post"): ("health_probe", "readonly_smoke"),
    ("production", "audit", "op"): ("health_probe", "readonly_smoke"),
}
