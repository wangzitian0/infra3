"""No test may discover or reach a container that it did not create (#466).

The machine that runs the suite may hold databases with real data, and the scripts under test
look for running containers. These guards apply before any test module is imported:

- `docker` and `podman` on PATH are stubs that fail (`helpers/no_containers/`).
- `DOCKER_HOST` and `CONTAINER_HOST` name no daemon, also in a child whose environment a test
  builds from nothing, so a rebuilt PATH does not reach the containers either.
- `BACKUP_AUTO_DISCOVER_PG` is `0`.

A test that fakes Docker puts its own stub first on PATH. A test that starts its own containers
asks for the `own_containers` fixture.
"""

from __future__ import annotations

import os
import subprocess
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

_STUBS = str(Path(__file__).resolve().parent / "helpers" / "no_containers")
_NO_DAEMON = "unix:///nonexistent/no-containers-in-tests"
_GUARD = {"DOCKER_HOST": _NO_DAEMON, "CONTAINER_HOST": _NO_DAEMON, "BACKUP_AUTO_DISCOVER_PG": "0"}
_OVERRIDES = ("DOCKER_CONTEXT", "CONTAINER_CONNECTION")  # each one beats the address
_CLIENT_KEYS = ("DOCKER_HOST", "CONTAINER_HOST", *_OVERRIDES)

# What the machine had, kept for `own_containers`. An xdist worker inherits the guarded values.
for _key in _CLIENT_KEYS:
    if os.environ.get(_key) not in (None, "", _NO_DAEMON):
        os.environ[f"INFRA3_TEST_{_key}"] = os.environ[_key]
for _key in _OVERRIDES:
    os.environ.pop(_key, None)
os.environ.update(_GUARD)
os.environ["PATH"] = os.pathsep.join([_STUBS, os.environ.get("PATH", os.defpath)])

_popen_init = subprocess.Popen.__init__


def _guarded_popen_init(self: Any, *args: Any, **kwargs: Any) -> None:
    env = kwargs.get("env")
    if env is not None and os.environ.get("DOCKER_HOST") == _NO_DAEMON:
        kwargs["env"] = {**_GUARD, **env}
    _popen_init(self, *args, **kwargs)


subprocess.Popen.__init__ = _guarded_popen_init


@pytest.fixture(scope="module")
def own_containers() -> Iterator[None]:
    """The real clients, for a module that starts, uses and removes its own containers."""
    with pytest.MonkeyPatch.context() as patch:
        path = os.environ["PATH"].split(os.pathsep)
        patch.setenv("PATH", os.pathsep.join(entry for entry in path if entry != _STUBS))
        for key in _CLIENT_KEYS:
            if saved := os.environ.get(f"INFRA3_TEST_{key}"):
                patch.setenv(key, saved)
            else:
                patch.delenv(key, raising=False)
        yield
