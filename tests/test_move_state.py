"""Handing resources from the state of one stack to another (#582), with the real `tofu`."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
WRAPPER = ROOT / ".github" / "actions" / "iac" / "run_iac_stack.sh"
MOVER = ROOT / "stacks" / "00-foundation" / "move_state.sh"
ADDRESSES = ("terraform_data.secret", "terraform_data.app")
KEEP = 'resource "terraform_data" "keep" { input = "k" }\n'
MOVED = """resource "terraform_data" "secret" {}
resource "terraform_data" "app" {
  for_each = toset(["a", "b"])
  input    = terraform_data.secret.id
}
output "secret" { value = terraform_data.secret.id }
"""

pytestmark = pytest.mark.skipif(shutil.which("tofu") is None, reason="tofu CLI not installed")


class Stacks:
    def __init__(self, tmp: Path) -> None:
        self.tmp = tmp
        self.env = {
            "PATH": os.environ["PATH"],
            "HOME": str(tmp),
            "REPO_ROOT": str(tmp),
            "STATE_ENCRYPTION_KEY": "k" * 32,
            "PLAN_BIND_SHA": "a" * 40,
        }
        self.code(source=KEEP + MOVED, target=KEEP)

    def code(self, **stacks: str) -> None:
        for name, text in stacks.items():
            (self.tmp / "stacks" / name).mkdir(parents=True, exist_ok=True)
            stack = self.tmp / "stacks" / name
            backend = f'terraform {{\n  backend "local" {{ path = "{stack}/state" }}\n}}\n'
            (stack / "backend.tf").write_text(backend, encoding="utf-8")
            (stack / "main.tf").write_text(text, encoding="utf-8")

    def wrapper(self, *args: str, **env: str) -> subprocess.CompletedProcess[str]:
        command = ["bash", str(MOVER if args[0].endswith("-state") else WRAPPER), *args]
        return subprocess.run(command, env=self.env | env, capture_output=True, text=True)

    def tofu(self, name: str, *args: str) -> str:
        stack = f"stacks/{name}"
        key = self.wrapper("print-tf-encryption", stack).stdout
        command = ["tofu", f"-chdir={self.tmp / stack}", *args]
        env = self.env | {"TF_ENCRYPTION": key}
        return subprocess.run(
            command, env=env, check=True, capture_output=True, text=True
        ).stdout  # fmt: skip

    def apply(self, *names: str) -> None:
        for name in names:
            self.tofu(name, "init", "-input=false")
            self.tofu(name, "apply", "-auto-approve", "-input=false")

    def summary(self, name: str) -> str:
        return self.wrapper("plan-summary", f"stacks/{name}").stdout.splitlines()[0]

    def files(self) -> list[bytes]:
        return [
            (self.tmp / "stacks" / name / "state").read_bytes() for name in ("source", "target")
        ]

    def move(
        self, backup: str, *, way: tuple[str, str] = ("source", "target"), **env: str
    ) -> subprocess.CompletedProcess[str]:
        source, target = (f"stacks/{name}" for name in way)
        env = {"CONFIRM_MOVE_STATE": f"{source}->{target}"} | env
        return self.wrapper("move-state", source, target, str(self.tmp / backup), *ADDRESSES, **env)

    def shim(self, script: str, at: str = "push") -> dict[str, str]:
        """An environment in which `script` runs before a push to a stack, or before a move."""
        (self.tmp / "bin").mkdir(exist_ok=True)
        (self.tmp / "bin/tofu").write_text(
            f"""#!/bin/bash
case "$1 $2 $3" in */at/stacks/*"state {at}" | *"/mv state {at}") {script} ;; esac
exec {shutil.which("tofu")} "$@"
""",
            encoding="utf-8",
        )
        (self.tmp / "bin/tofu").chmod(0o755)
        return {"PATH": f"{self.tmp}/bin:{os.environ['PATH']}"}


@pytest.fixture
def stacks(tmp_path: Path) -> Stacks:
    made = Stacks(tmp_path)
    made.apply("source", "target")
    return made


def test_a_moved_secret_survives_and_both_plans_change_nothing(stacks: Stacks) -> None:
    secret = json.loads(stacks.tofu("source", "output", "-json"))["secret"]["value"]
    before = stacks.files()

    checked = stacks.move("check", CONFIRM_MOVE_STATE="")
    assert checked.returncode == 0 and "nothing was written" in checked.stdout, checked.stderr
    assert stacks.files() == before
    tree = sorted(stacks.tmp.glob("stacks/**/[!s]*"))

    moved = stacks.move("backup")
    assert moved.returncode == 0, moved.stderr
    assert secret not in moved.stdout + moved.stderr
    assert sorted(stacks.tmp.glob("stacks/**/[!s]*")) == tree  # the checkout stays clean
    stacks.code(source=KEEP, target=KEEP + MOVED)
    nothing = "create=0 update=0 replace=0 delete=0 forget=0 import=0 move=0"
    assert f"{nothing} noop=1" in stacks.summary("source")
    assert f"{nothing} noop=4" in stacks.summary("target")
    stacks.apply("target")
    assert json.loads(stacks.tofu("target", "output", "-json"))["secret"]["value"] == secret
    for copy in ("from.tfstate", "to.tfstate"):
        text = (stacks.tmp / "backup" / copy).read_text("utf-8")
        assert "encrypted_data" in json.loads(text) and secret not in text


def test_the_way_back_is_the_move_the_other_way_also_after_an_apply(stacks: Stacks) -> None:
    assert stacks.move("backup").returncode == 0
    again = stacks.move("backup")
    assert again.returncode != 0 and "File exists" in again.stderr
    later = 'resource "terraform_data" "later" { input = "l" }\n'
    stacks.code(source=KEEP, target=KEEP + MOVED + later)
    stacks.apply("source", "target")

    # A backup must not take back what was applied since.
    before = stacks.files()
    args = ("stacks/source", "stacks/target", str(stacks.tmp / "backup"))
    assert stacks.wrapper("restore-state", *args).returncode != 0
    assert stacks.files() == before

    back = stacks.move("back", way=("target", "source"))
    assert back.returncode == 0, back.stderr
    stacks.code(source=KEEP + MOVED, target=KEEP + later)
    nothing = "create=0 update=0 replace=0 delete=0 forget=0 import=0 move=0"
    assert f"{nothing} noop=4" in stacks.summary("source")
    assert f"{nothing} noop=2" in stacks.summary("target")


def test_a_move_that_stops_between_its_two_writes_can_be_undone(stacks: Stacks) -> None:
    env = stacks.shim('case "$1" in */source) exit 1 ;; esac')
    half = stacks.move("backup", **env)
    args = ("stacks/source", "stacks/target", str(stacks.tmp / "backup"))
    assert half.returncode != 0 and " ".join(("run restore-state", *args)) in half.stderr

    done = stacks.wrapper("restore-state", *args)
    assert done.returncode == 0, done.stderr
    nothing = "create=0 update=0 replace=0 delete=0"
    assert nothing in stacks.summary("source") and nothing in stacks.summary("target")


def test_an_apply_that_finished_in_between_is_not_overwritten(stacks: Stacks) -> None:
    state, newer = stacks.tmp / "stacks/target/state", stacks.tmp / "newer"
    old = state.read_bytes()
    stacks.code(target=KEEP.replace('"k"', '"applied meanwhile"'))
    stacks.apply("target")
    shutil.copy(state, newer)
    state.write_bytes(old)

    done = stacks.move("backup", **stacks.shim(f"cp '{newer}' '{state}'"))

    assert done.returncode != 0 and "nothing has moved" in done.stderr, done.stderr
    assert state.read_bytes() == newer.read_bytes()


@pytest.mark.parametrize("name", ["HUP", "INT", "TERM"])
def test_a_signal_leaves_no_plain_state_behind(stacks: Stacks, name: str) -> None:
    before, seen = stacks.files(), stacks.tmp / "seen"
    env = stacks.shim(f'readlink -f from.json "${{1#*=}}" > "{seen}"; kill -{name} $PPID', "mv")

    assert stacks.move("backup", **env).returncode > 128
    plain = Path(seen.read_text("utf-8").splitlines()[-1])
    assert plain.is_relative_to("/dev/shm") and not plain.exists()
    assert stacks.files() == before


def test_a_move_without_room_in_memory_does_not_start(stacks: Stacks) -> None:
    env = stacks.shim("")
    (stacks.tmp / "bin/df").write_text("#!/bin/bash\nprintf 'Avail\\n  499\\n'\n", "utf-8")
    (stacks.tmp / "bin/df").chmod(0o755)

    done = stacks.move("backup", **env)

    assert done.returncode == 1 and "500 MB" in done.stderr
    assert not (stacks.tmp / "backup").exists()


def test_a_move_that_cannot_be_complete_writes_nothing(stacks: Stacks) -> None:
    before = stacks.files()
    args = ("stacks/source", "stacks/target", str(stacks.tmp / "b"))
    confirmed = {"CONFIRM_MOVE_STATE": "stacks/source->stacks/target"}

    for addresses in (("terraform_data.secret", "terraform_data.absent"), ("terraform_data.keep",)):
        shutil.rmtree(stacks.tmp / "b", ignore_errors=True)
        done = stacks.wrapper("move-state", *args, *addresses, **confirmed)
        assert done.returncode != 0, addresses
        assert stacks.files() == before
