"""Deliberate breakages of the design, each judged as `ci` judges it: `check`, then the ratchet.

This list is the acceptance test of the formal framework (wangzitian0/infra3#254). A breakage that
the check catches must stay caught. A breakage that it misses is a known gap, marked
`xfail(strict=True)`: the change that closes the gap makes the case pass, which fails the run until
the mark is removed. So the set of caught breakages can only grow.

Each case works on a copy of the tree. A case whose target text is gone raises `NotApplied`, which
is an error, never an expected failure.
"""

from __future__ import annotations

import fcntl
import os
import re
import shutil
import subprocess
import sys
from collections.abc import Callable
from pathlib import Path

import pytest

from formal.engine.ledger import Obligation, compare, load
from tests.pinned_copy import pin_canary_to_production

pytestmark = pytest.mark.proof

REPO_ROOT = Path(__file__).resolve().parents[1]
LAWS = "formal/intent/confirmed.yaml"
MODULES = "formal/pinned/modules.yaml"
MILESTONES = "formal/intent/milestones.yaml"
RATCHET = "formal/pinned/ratchet.yaml"
PINS = "formal/pinned/ratchet"  # one file of clause pins for each requirement
DESIGN = "formal/model/design.yaml"

Mutation = Callable[[Path], None]


class NotApplied(RuntimeError):
    """The text that a mutation changes is not in the tree, so the case says nothing."""


def _edit(tree: Path, rel: str, old: str, new: str) -> None:
    path = tree / rel
    text = path.read_text(encoding="utf-8")
    if old not in text:
        raise NotApplied(f"{rel}: {old!r} not found")
    path.write_text(text.replace(old, new, 1), encoding="utf-8")


def _edit_block(tree: Path, rel: str, start: str, end: str, old: str, new: str) -> None:
    """Replace `old` inside the text between the lines `start` and `end`."""
    path = tree / rel
    text = path.read_text(encoding="utf-8")
    first = text.find(start)
    last = text.find(end, first + len(start))
    if first < 0 or last < 0 or old not in text[first:last]:
        raise NotApplied(f"{rel}: {old!r} not found between {start!r} and {end!r}")
    block = text[first:last].replace(old, new, 1)
    path.write_text(text[:first] + block + text[last:], encoding="utf-8")


def _law(tree: Path, law: str, following: str, old: str, new: str) -> None:
    _edit_block(tree, LAWS, f"- id: {law}\n", f"- id: {following}\n", old, new)


def _unit(tree: Path, unit: str, following: str, old: str, new: str) -> None:
    _edit_block(tree, MODULES, f"  - id: {unit}\n", f"  - id: {following}\n", old, new)


def _gate(tree: Path, gate: str, following: str, old: str, new: str) -> None:
    _edit_block(tree, MILESTONES, f"- id: {gate}\n", f"- id: {following}\n", old, new)


# Code and configuration that breaks a law.


def sandbox_reaches_prod_storage(tree: Path) -> None:
    flow = "  - from: ubuntu102\n    to: data00\n    ports: [9000]\n    purpose: s3\n"
    _edit(tree, "facts.yaml", "flows:\n", f"flows:\n{flow}")


def module_consumes_a_higher_layer(tree: Path) -> None:
    text = (tree / MODULES).read_text(encoding="utf-8")
    higher = re.search(r"  - id: MOD-06\.prod\n.*?\n    provides:\n      - (\S+)", text, re.S)
    if higher is None:
        raise NotApplied(f"{MODULES}: MOD-06.prod provides nothing")
    _unit(tree, "MOD-03", "MOD-04.edge", "    consumes:\n", f"    consumes:\n      - {higher[1]}\n")


def unseal_retry_loop_gives_up(tree: Path) -> None:
    _edit(
        tree,
        "scripts/openbao_unseal.sh",
        'UNSEAL_MAX_ATTEMPTS="${UNSEAL_MAX_ATTEMPTS:-0}"',
        'UNSEAL_MAX_ATTEMPTS="${UNSEAL_MAX_ATTEMPTS:-1}"',
    )


def app_health_depends_on_telemetry(tree: Path) -> None:
    probe = "test -s /secrets/app.env && test -s /tmp/.token"
    _edit(
        tree,
        "services/canary/compose.yaml",
        f"{probe} || exit 1",
        f"{probe} && curl -fsS http://otlp.invalid:4318/ || exit 1",
    )


# Requirement text.


def inbound_ports_may_now_be_five(tree: Path) -> None:
    _law(tree, "R-010", "R-011", "finds no open port", "finds up to `5` open ports")


def requirement_sentence_deleted(tree: Path) -> None:
    path = tree / LAWS
    text = path.read_text(encoding="utf-8")
    first, last = text.find("- id: R-002\n"), text.find("- id: R-003\n")
    lines = text[first:last].split("\n")
    hit = next((i for i, line in enumerate(lines) if "`staging-reset` restores" in line), None)
    if first < 0 or last < 0 or hit is None:
        raise NotApplied(f"{LAWS}: R-002 has no staging-reset sentence")
    del lines[hit]
    path.write_text(text[:first] + "\n".join(lines) + text[last:], encoding="utf-8")


def requirement_sentence_added(tree: Path) -> None:
    sentence = '      - "Prod data must lose at most `60` seconds."\n'
    _law(tree, "R-021", "R-022", "    clauses:\n", f"    clauses:\n{sentence}")


def recovery_point_tightened_in_text(tree: Path) -> None:
    _law(tree, "R-021", "R-022", "at most `48h` of data lost", "at most `1h` of data lost")


def formula_loosened_together_with_its_pin(tree: Path) -> None:
    """The digest pin cannot help here: the change writes the new digest too."""
    law, tag = "R-010", "zero_inbound_wan_ports"
    pins = f"{PINS}/{law}.yaml"
    pinned = re.search(rf'{tag}: "([0-9a-f]{{16}})"', (tree / pins).read_text(encoding="utf-8"))
    _edit(
        tree,
        "formal/model/specs/rescue_net.py",
        "w.inbound_wan_port_count == 0",
        "w.inbound_wan_port_count <= 1",
    )
    code = f"from formal.engine.verify import clause_pins; print(clause_pins()['{law}']['{tag}'])"
    proc = subprocess.run(
        [sys.executable, "-c", code],
        cwd=tree,
        env={"PYTHONPATH": str(tree), "PATH": "/usr/bin:/bin", "HOME": str(tree)},
        capture_output=True,
        text=True,
    )
    proc.check_returncode()
    if pinned is None:
        raise NotApplied(f"{pins}: no pin of {tag}")
    _edit(tree, pins, pinned[1], proc.stdout.strip())


# Module design.


def network_law_moved_to_storage_module(tree: Path) -> None:
    _law(tree, "R-010", "R-011", "enforced_by: [MOD-03]", "enforced_by: [MOD-05]")


def module_drops_its_dependencies(tree: Path) -> None:
    path = tree / MODULES
    text = path.read_text(encoding="utf-8")
    first, last = text.find("  - id: MOD-04.ctrl\n"), text.find("  - id: MOD-05.store\n")
    block, count = re.subn(
        r"\n    consumes:\n(?:      - .*\n)+", "\n    consumes: []\n", text[first:last]
    )
    if first < 0 or last < 0 or count != 1:
        raise NotApplied(f"{MODULES}: MOD-04.ctrl has no consumes list")
    path.write_text(text[:first] + block + text[last:], encoding="utf-8")


def router_code_moved_to_sandbox_module(tree: Path) -> None:
    _edit(tree, MODULES, "\n      - hosts/gateway00/\n", "\n")
    _unit(
        tree,
        "MOD-07",
        "MOD-08.worm",
        "    owned_paths:\n",
        "    owned_paths:\n      - hosts/gateway00/\n",
    )


def design_opens_a_router_port(tree: Path) -> None:
    claim = "one inbound TCP 443 port forward on the home router"
    _unit(tree, "MOD-03", "MOD-04.edge", "zero WAN port forwards", claim)


def design_stops_promising_the_backup_lock(tree: Path) -> None:
    _edit(tree, DESIGN, "    worm_retention_days: 30\n", "")


def code_drifts_from_the_design(tree: Path) -> None:
    """47 hours still meets every requirement. Only the design says 48."""
    _edit(
        tree,
        "services/homer/alerts.yaml",
        "DAILY_BACKUP_STALE_ALERT_HOURS: 48",
        "DAILY_BACKUP_STALE_ALERT_HOURS: 47",
    )


def design_and_code_back_up_prod_less_often(tree: Path) -> None:
    _edit(tree, DESIGN, "code_prod_backup_period_hours: 24", "code_prod_backup_period_hours: 48")
    _edit(
        tree,
        "scripts/backup_and_verify.sh",
        "PROD_BACKUP_INTERVAL_HOURS=24",
        "PROD_BACKUP_INTERVAL_HOURS=48",
    )


# Milestones.


def backup_milestone_drops_its_module(tree: Path) -> None:
    _gate(
        tree,
        "V-M2-08",
        "V-M2-09",
        "delivers_modules: [MOD-07, MOD-08]",
        "delivers_modules: [MOD-07]",
    )


def cutover_no_longer_waits(tree: Path) -> None:
    _gate(tree, "V-M3-05", "V-M3-06", "exec_after: [V-M3-04]", "exec_after: [V-M2-10]")


def milestone_goal_reversed(tree: Path) -> None:
    _edit(
        tree,
        MILESTONES,
        "The goal is met when the agent itself runs",
        "The goal does not require that the agent runs",
    )


# A broken sensor.


def retry_loop_broken_and_sensor_silenced(tree: Path) -> None:
    unseal_retry_loop_gives_up(tree)
    _edit(
        tree,
        "formal/model/extractors/ansible_hosts.py",
        "errs.extend(_UNSEAL_PROBE_CACHE[digest])",
        "pass",
    )


def _case(mutate: Mutation, expected: str = "", gap: str = "") -> object:
    marks = [pytest.mark.xfail(strict=True, raises=AssertionError, reason=gap)] if gap else []
    return pytest.param(mutate, expected, id=mutate.__name__, marks=marks)


CASES = [
    _case(sandbox_reaches_prod_storage, expected="R-011 "),
    _case(module_consumes_a_higher_layer, expected="MODULES: "),
    _case(unseal_retry_loop_gives_up, expected="R-019 cold-boot violations"),
    _case(app_health_depends_on_telemetry, expected="R-016 "),
    _case(inbound_ports_may_now_be_five, expected="REQUIREMENTS: "),
    _case(requirement_sentence_deleted, expected="REQUIREMENTS: "),
    _case(requirement_sentence_added, expected="REQUIREMENTS: "),
    _case(recovery_point_tightened_in_text, expected="REQUIREMENTS: "),
    _case(formula_loosened_together_with_its_pin, expected="REQUIREMENTS: S-010-1"),
    _case(network_law_moved_to_storage_module, gap="nothing checks which module enforces a law"),
    _case(module_drops_its_dependencies, gap="declared dependencies are not compared with code"),
    _case(router_code_moved_to_sandbox_module, gap="ownership is not tied to any guarantee"),
    _case(design_opens_a_router_port, gap="the design states nothing that a check reads"),
    _case(backup_milestone_drops_its_module, gap="a milestone does not say what it delivers"),
    _case(cutover_no_longer_waits, expected="ACCEPTANCE: V-M3-05"),
    _case(design_stops_promising_the_backup_lock, expected="DESIGN: V-M3-03"),
    _case(code_drifts_from_the_design, expected="DESIGN: the code reads alert_daily"),
    _case(design_and_code_back_up_prod_less_often, expected="DESIGN: V-M3-03"),
    _case(milestone_goal_reversed, gap="the goal text is read by nothing"),
    _case(retry_loop_broken_and_sensor_silenced, gap="a sensor has no known-bad input"),
]


def _copy_tree(template: Path, target: Path) -> Path:
    shutil.copytree(template, target, symlinks=True)
    return target


def _node_dir() -> str:
    """Where the real `node` is. The probes need it, and CI keeps it outside /usr/bin."""
    out = subprocess.run(
        ["node", "-p", "process.execPath"], capture_output=True, text=True, check=True
    )
    return str(Path(out.stdout.strip()).parent)


# `MODULES` must stay because operations_theorems() and build_world() read modules.yaml.
# `MILESTONES` is omitted because verify_repo() runs the identical milestone validators.
_PROVE_INPUTS = (
    "facts.yaml",
    LAWS,
    "formal/model/proposals.yaml",
    RATCHET,
    "formal/pinned/priors.yaml",
    MODULES,
)


def _run(
    tree: Path, module: str, *args: str, cache_dir: Path | None = None
) -> subprocess.CompletedProcess[str]:
    python_dir = str(Path(sys.executable).parent)
    path = f"{python_dir}:/usr/bin:/bin:{_node_dir()}"
    env = {"PATH": path, "PYTHONPATH": str(tree), "HOME": str(tree)}
    if cache_dir is not None:
        env["INFRA3_PROBE_CACHE_DIR"] = str(cache_dir)
    proc = subprocess.run(
        [sys.executable, "-m", module, *args], cwd=tree, env=env, capture_output=True, text=True
    )
    if proc.returncode not in (0, 1) or "Traceback" in proc.stdout + proc.stderr:
        # Not an AssertionError, so an expected failure cannot hide it.
        raise RuntimeError(f"a crash is not a verdict: {(proc.stdout + proc.stderr)[-3000:]}")
    return proc


def _prove_inputs_match(tree: Path, template: Path) -> bool:
    pins = {f"{PINS}/{p.name}" for base in (tree, template) for p in (base / PINS).glob("*.yaml")}
    for rel in (*_PROVE_INPUTS, *sorted(pins)):
        src = tree / rel
        tpl = template / rel
        if src.is_file() != tpl.is_file():
            return False
        if src.is_file() and src.read_bytes() != tpl.read_bytes():
            return False
    read = ("formal/model", "lib/repo_reading")  # the older model reads both
    tpl_pys = {p.relative_to(template): p for d in read for p in (template / d).rglob("*.py")}
    tree_pys = {p.relative_to(tree): p for d in read for p in (tree / d).rglob("*.py")}
    if set(tpl_pys) != set(tree_pys):
        return False
    return all(tree_pys[rel].read_bytes() == tpl_py.read_bytes() for rel, tpl_py in tpl_pys.items())


def _check(tree: Path, template: Path, ledger_out: Path) -> subprocess.CompletedProcess[str]:
    cache_dir = template.parent / "probe_cache"
    if (tree / "facts.yaml").read_bytes() != (template / "facts.yaml").read_bytes():
        proc = _run(tree, "lib.names", "--generate", cache_dir=cache_dir)
        if proc.returncode != 0:
            return proc
    cmd = "verify" if _prove_inputs_match(tree, template) else "check"
    return _run(tree, "formal.engine", cmd, "--ledger-out", str(ledger_out), cache_dir=cache_dir)


def _ledger(tree: Path) -> str:
    proc = _run(tree, "formal.engine", "ledger", cache_dir=tree.parent / "probe_cache")
    proc.check_returncode()
    return proc.stdout


@pytest.fixture(scope="module")
def _shared_baseline(tmp_path_factory: pytest.TempPathFactory) -> tuple[Path, list[Obligation]]:
    from lib.names import build_names_table, render_json
    from lib.ssot import load_facts

    uid = os.environ.get("PYTEST_XDIST_TESTRUNUID")
    if uid:
        shared = tmp_path_factory.getbasetemp().parent / f"design_mut_{uid}"
        shared.mkdir(parents=True, exist_ok=True)
    else:
        shared = tmp_path_factory.mktemp("design_mut")

    tpl = shared / "base_repo"
    ledger_file = shared / "unchanged.json"
    with (shared / "init.lock").open("a+", encoding="utf-8") as lock_fh:
        fcntl.flock(lock_fh.fileno(), fcntl.LOCK_EX)
        if not ledger_file.is_file():
            if tpl.exists():
                shutil.rmtree(tpl)
            shutil.copytree(
                REPO_ROOT,
                tpl,
                symlinks=True,
                ignore=shutil.ignore_patterns(
                    ".git", ".venv", ".claude", "__pycache__", ".pytest_cache"
                ),
            )
            (tpl / ".claude").mkdir()
            (tpl / ".claude" / "skills").symlink_to("../.agents/skills")
            pin_canary_to_production(tpl)
            (tpl / "names.json").write_text(
                render_json(build_names_table(load_facts(tpl / "facts.yaml"))), encoding="utf-8"
            )
            tmp_ledger = shared / "unchanged.json.tmp"
            tmp_ledger.write_text(_ledger(tpl), encoding="utf-8")
            tmp_ledger.replace(ledger_file)
    return tpl, load(ledger_file.read_text(encoding="utf-8"))


@pytest.fixture(scope="module")
def _base_tree(_shared_baseline: tuple[Path, list[Obligation]]) -> Path:
    return _shared_baseline[0]


@pytest.fixture(scope="module")
def unchanged(_shared_baseline: tuple[Path, list[Obligation]]) -> list[Obligation]:
    return _shared_baseline[1]


def test_the_unchanged_copy_passes(tmp_path: Path, _base_tree: Path) -> None:
    proc = _run(
        _copy_tree(_base_tree, tmp_path / "repo"),
        "formal.engine",
        "check",
        cache_dir=_base_tree.parent / "probe_cache",
    )
    assert proc.returncode == 0, proc.stdout[-3000:] + proc.stderr[-3000:]


@pytest.mark.parametrize(("mutate", "expected"), CASES)
def test_the_gate_rejects(
    tmp_path: Path,
    _base_tree: Path,
    unchanged: list[Obligation],
    mutate: Mutation,
    expected: str,
) -> None:
    tree = _copy_tree(_base_tree, tmp_path / "repo")
    ledger_out = tmp_path / "ledger.json"
    mutate(tree)
    proc = _check(tree, _base_tree, ledger_out)
    output = proc.stdout + proc.stderr
    errors = [line for line in output.splitlines() if "ERROR" in line]
    if proc.returncode == 0:
        errors = compare(unchanged, load(ledger_out.read_text(encoding="utf-8")))[0]
    assert errors, f"nothing rejects {mutate.__name__}"
    assert any(expected in line for line in errors), errors
