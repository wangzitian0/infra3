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
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from collections.abc import Callable, Iterator
from pathlib import Path

import pytest

from formal.engine.ledger import Obligation, compare, dump, load
from tests.pinned_copy import pin_canary_to_production

pytestmark = pytest.mark.proof

REPO_ROOT = Path(__file__).resolve().parents[1]
LAWS = "formal/intent/confirmed.yaml"
MODULES = "formal/pinned/modules.yaml"
MILESTONES = "formal/intent/milestones.yaml"
RATCHET = "formal/pinned/ratchet.yaml"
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
    _law(tree, "R-010", "R-011", "must equal `0`", "may be up to `5`")


def requirement_sentence_deleted(tree: Path) -> None:
    path = tree / LAWS
    text = path.read_text(encoding="utf-8")
    first, last = text.find("- id: R-010\n"), text.find("- id: R-011\n")
    lines = text[first:last].split("\n")
    hit = next((i for i, line in enumerate(lines) if "TCP 25" in line), None)
    if first < 0 or last < 0 or hit is None:
        raise NotApplied(f"{LAWS}: R-010 has no TCP 25 sentence")
    del lines[hit]
    path.write_text(text[:first] + "\n".join(lines) + text[last:], encoding="utf-8")


def requirement_sentence_added(tree: Path) -> None:
    sentence = '      - "Prod data must lose at most `60` seconds."\n'
    _law(tree, "R-021", "R-022", "    clauses:\n", f"    clauses:\n{sentence}")


def recovery_point_tightened_in_text(tree: Path) -> None:
    _law(tree, "R-021", "R-022", "prod RPO `<= 24h`", "prod RPO `<= 1h`")


def formula_loosened_together_with_its_pin(tree: Path) -> None:
    """The digest pin cannot help here: the change writes the new digest too."""
    law, tag = "R-010", "zero_inbound_wan_ports"
    pinned = re.search(rf'{tag}: "([0-9a-f]{{16}})"', (tree / RATCHET).read_text(encoding="utf-8"))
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
        raise NotApplied(f"{RATCHET}: no pin of {tag}")
    _edit(tree, RATCHET, pinned[1], proc.stdout.strip())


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


_LEDGER_MARKER = "\n---INFRA3-LEDGER-JSON---\n"
_GATE_SCRIPT = (
    "import functools, sys\n"
    "from formal.engine import cli\n"
    "cli._verify_tree = functools.cache(cli._verify_tree)\n"
    "rc = cli.main(['check'])\n"
    "if rc == 0:\n"
    f"    sys.stdout.write({_LEDGER_MARKER!r})\n"
    "    sys.stdout.flush()\n"
    "    rc = cli.main(['ledger'])\n"
    "raise SystemExit(rc)\n"
)

_WORKER_SCRIPT = (
    "import functools, io, json, sys, traceback\n"
    "from formal.engine import cli, paths\n"
    "from formal.model.extractors import env_graph\n"
    "real_out = sys.stdout\n"
    "real_in = sys.stdin\n"
    "prove_paths = (\n"
    "    paths.CONFIRMED_PATH,\n"
    "    paths.PROPOSALS_PATH,\n"
    "    paths.RATCHET_PATH,\n"
    "    paths.MODULES_PATH,\n"
    "    paths.MILESTONES_PATH,\n"
    "    paths.PRIORS_PATH,\n"
    "    paths.FACTS_PATH,\n"
    ")\n"
    "prove_cache = {}\n"
    "orig_run_prove = cli._run_prove\n"
    "orig_verify_tree = cli._verify_tree\n"
    "for _line in real_in:\n"
    "    out_buf = io.StringIO()\n"
    "    err_buf = io.StringIO()\n"
    "    rc = 2\n"
    "    try:\n"
    "        env_graph._cached_universe.cache_clear()\n"
    "        def _cached_prove():\n"
    "            key = tuple(\n"
    "                p.read_bytes() if p.is_file() else b'<MISSING>' for p in prove_paths\n"
    "            ) + (repr(env_graph.env_universe(paths.REPO_ROOT)).encode('utf-8'),)\n"
    "            if key not in prove_cache:\n"
    "                p_out = io.StringIO()\n"
    "                p_err = io.StringIO()\n"
    "                prev_out, prev_err = sys.stdout, sys.stderr\n"
    "                sys.stdout, sys.stderr = p_out, p_err\n"
    "                try:\n"
    "                    p_rc = orig_run_prove()\n"
    "                finally:\n"
    "                    sys.stdout, sys.stderr = prev_out, prev_err\n"
    "                prove_cache[key] = (p_rc, p_out.getvalue(), p_err.getvalue())\n"
    "            p_rc, p_out_s, p_err_s = prove_cache[key]\n"
    "            sys.stdout.write(p_out_s)\n"
    "            sys.stderr.write(p_err_s)\n"
    "            return p_rc\n"
    "        cli._run_prove = _cached_prove\n"
    "        cli._verify_tree = functools.cache(orig_verify_tree)\n"
    "        sys.stdout, sys.stderr = out_buf, err_buf\n"
    "        try:\n"
    "            rc = cli.main(['check'])\n"
    "            if rc == 0:\n"
    f"                sys.stdout.write({_LEDGER_MARKER!r})\n"
    "                sys.stdout.flush()\n"
    "                rc = cli.main(['ledger'])\n"
    "        except SystemExit as exc:\n"
    "            rc = exc.code if isinstance(exc.code, int) else 1\n"
    "    except Exception:\n"
    "        err_buf.write(traceback.format_exc())\n"
    "        rc = 2\n"
    "    finally:\n"
    "        cli._run_prove = orig_run_prove\n"
    "        cli._verify_tree = orig_verify_tree\n"
    "        sys.stdout = real_out\n"
    "        sys.stderr = sys.__stderr__\n"
    "    real_out.write(json.dumps({'rc': rc, 'stdout': out_buf.getvalue(),\n"
    "                               'stderr': err_buf.getvalue()}) + '\\n')\n"
    "    real_out.flush()\n"
)


def _snapshot_tree(root: Path) -> dict[str, tuple[str, bytes]]:
    snap: dict[str, tuple[str, bytes]] = {}
    for dirpath, dirs, files in os.walk(root):
        base = Path(dirpath)
        kept_dirs: list[str] = []
        for d in sorted(dirs):
            full = base / d
            if os.path.islink(full):
                rel = full.relative_to(root).as_posix()
                snap[rel] = ("L", os.readlink(full).encode("utf-8", errors="surrogateescape"))
            else:
                kept_dirs.append(d)
        dirs[:] = kept_dirs
        for fname in sorted(files):
            full = base / fname
            rel = full.relative_to(root).as_posix()
            if os.path.islink(full):
                snap[rel] = ("L", os.readlink(full).encode("utf-8", errors="surrogateescape"))
            else:
                snap[rel] = ("F", full.read_bytes())
    return snap


def _diff_trees(base: Path, target: Path) -> set[str]:
    base_snap = _snapshot_tree(base)
    target_snap = _snapshot_tree(target)
    return {
        rel
        for rel in base_snap.keys() | target_snap.keys()
        if base_snap.get(rel) != target_snap.get(rel)
    }


def _sync_paths(src_root: Path, dst_root: Path, rels: set[str]) -> None:
    for rel in sorted(rels):
        src = src_root / rel
        dst = dst_root / rel
        if os.path.islink(dst) or dst.is_file():
            dst.unlink()
        elif dst.is_dir():
            shutil.rmtree(dst)
        if os.path.islink(src):
            dst.parent.mkdir(parents=True, exist_ok=True)
            os.symlink(os.readlink(src), dst)
        elif src.is_file():
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(src, dst)


class _GateWorker:
    def __init__(self, tree: Path, home_dir: Path) -> None:
        self.tree = tree
        python_dir = str(Path(sys.executable).parent)
        path = f"{python_dir}:/usr/bin:/bin:{_node_dir()}"
        env = {"PATH": path, "PYTHONPATH": str(tree), "HOME": str(home_dir)}
        self._proc = subprocess.Popen(
            [sys.executable, "-u", "-c", _WORKER_SCRIPT],
            cwd=tree,
            env=env,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )

    def run(self) -> subprocess.CompletedProcess[str]:
        assert self._proc.stdin is not None and self._proc.stdout is not None
        self._proc.stdin.write("run\n")
        self._proc.stdin.flush()
        line = self._proc.stdout.readline()
        if not line:
            stderr = self._proc.stderr.read() if self._proc.stderr is not None else ""
            raise RuntimeError(f"a crash is not a verdict: worker exited early: {stderr[-3000:]}")
        payload = json.loads(line)
        rc = int(payload["rc"])
        out = str(payload["stdout"])
        err = str(payload["stderr"])
        if rc not in (0, 1) or "Traceback" in out + err:
            raise RuntimeError(f"a crash is not a verdict: {(out + err)[-3000:]}")
        return subprocess.CompletedProcess(["gate-worker"], rc, out, err)

    def close(self) -> None:
        if self._proc.stdin is not None:
            self._proc.stdin.close()
        try:
            self._proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            self._proc.kill()
            self._proc.wait(timeout=5)


def _copy_tree(template: Path, target: Path) -> Path:
    shutil.copytree(template, target, symlinks=True)
    return target


def _node_dir() -> str:
    """Where the real `node` is. The probes need it, and CI keeps it outside /usr/bin."""
    out = subprocess.run(
        ["node", "-p", "process.execPath"], capture_output=True, text=True, check=True
    )
    return str(Path(out.stdout.strip()).parent)


def _run_cmd(tree: Path, args: list[str]) -> subprocess.CompletedProcess[str]:
    python_dir = str(Path(sys.executable).parent)
    path = f"{python_dir}:/usr/bin:/bin:{_node_dir()}"
    env = {"PATH": path, "PYTHONPATH": str(tree), "HOME": str(tree)}
    proc = subprocess.run(args, cwd=tree, env=env, capture_output=True, text=True)
    if proc.returncode not in (0, 1) or "Traceback" in proc.stdout + proc.stderr:
        # Not an AssertionError, so an expected failure cannot hide it.
        raise RuntimeError(f"a crash is not a verdict: {(proc.stdout + proc.stderr)[-3000:]}")
    return proc


def _run(tree: Path, module: str, command: str) -> subprocess.CompletedProcess[str]:
    return _run_cmd(tree, [sys.executable, "-m", module, command])


def _sync_names(tree: Path, template: Path) -> subprocess.CompletedProcess[str] | None:
    if (tree / "facts.yaml").read_bytes() == (template / "facts.yaml").read_bytes():
        return None
    return _run(tree, "lib.names", "--generate")


def _check(tree: Path, template: Path) -> subprocess.CompletedProcess[str]:
    proc = _sync_names(tree, template)
    if proc is not None and proc.returncode != 0:
        return proc
    return _run(tree, "formal.engine", "check")


def _ledger(tree: Path) -> list[Obligation]:
    proc = _run(tree, "formal.engine", "ledger")
    proc.check_returncode()
    return load(proc.stdout)


@pytest.fixture(scope="module")
def _base_tree(tmp_path_factory: pytest.TempPathFactory) -> Path:
    from lib.names import build_names_table, render_json
    from lib.ssot import load_facts

    tpl = tmp_path_factory.mktemp("base_tree") / "repo"
    shutil.copytree(
        REPO_ROOT,
        tpl,
        symlinks=True,
        ignore=shutil.ignore_patterns(".git", ".venv", ".claude", "__pycache__", ".pytest_cache"),
    )
    (tpl / ".claude").mkdir()
    (tpl / ".claude" / "skills").symlink_to("../.agents/skills")
    pin_canary_to_production(tpl)
    (tpl / "names.json").write_text(
        render_json(build_names_table(load_facts(tpl / "facts.yaml"))), encoding="utf-8"
    )
    return tpl


@pytest.fixture(scope="module")
def unchanged(tmp_path_factory: pytest.TempPathFactory, _base_tree: Path) -> list[Obligation]:
    uid = os.environ.get("PYTEST_XDIST_TESTRUNUID")
    if not uid:
        return _ledger(_copy_tree(_base_tree, tmp_path_factory.mktemp("unchanged") / "repo"))
    shared_dir = tmp_path_factory.getbasetemp().parent
    lock_path = shared_dir / f"unchanged-ledger-{uid}.lock"
    ledger_path = shared_dir / f"unchanged-ledger-{uid}.json"
    with lock_path.open("a+") as fh:
        fcntl.flock(fh, fcntl.LOCK_EX)
        if ledger_path.is_file():
            return load(ledger_path.read_text(encoding="utf-8"))
        rows = _ledger(_copy_tree(_base_tree, tmp_path_factory.mktemp("unchanged") / "repo"))
        fd, tmp_name = tempfile.mkstemp(dir=shared_dir, suffix=".json")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as out:
                out.write(dump(rows))
            os.replace(tmp_name, ledger_path)
        except BaseException:
            Path(tmp_name).unlink(missing_ok=True)
            raise
        return rows


@pytest.fixture(scope="module")
def _gate_worker(
    tmp_path_factory: pytest.TempPathFactory, _base_tree: Path
) -> Iterator[_GateWorker]:
    worker = _GateWorker(
        _copy_tree(_base_tree, tmp_path_factory.mktemp("gate_worker") / "repo"),
        tmp_path_factory.mktemp("gate_worker_home"),
    )
    try:
        yield worker
    finally:
        worker.close()


def test_the_unchanged_copy_passes(tmp_path: Path, _base_tree: Path) -> None:
    proc = _check(_copy_tree(_base_tree, tmp_path / "repo"), _base_tree)
    assert proc.returncode == 0, proc.stdout[-3000:] + proc.stderr[-3000:]


@pytest.mark.parametrize(("mutate", "expected"), CASES)
def test_the_gate_rejects(
    tmp_path: Path,
    _base_tree: Path,
    _gate_worker: _GateWorker,
    unchanged: list[Obligation],
    mutate: Mutation,
    expected: str,
) -> None:
    tree = _copy_tree(_base_tree, tmp_path / "repo")
    mutate(tree)
    changed = _diff_trees(_base_tree, tree)
    if any(rel.endswith(".py") for rel in changed):
        names_proc = _sync_names(tree, _base_tree)
        if names_proc is not None and names_proc.returncode != 0:
            output = names_proc.stdout + names_proc.stderr
            errors = [line for line in output.splitlines() if "ERROR" in line]
        else:
            proc = _run_cmd(tree, [sys.executable, "-c", _GATE_SCRIPT])
            if proc.returncode != 0:
                if _LEDGER_MARKER in proc.stdout:
                    raise RuntimeError(
                        f"ledger failed after check passed: {(proc.stdout + proc.stderr)[-3000:]}"
                    )
                output = proc.stdout + proc.stderr
                errors = [line for line in output.splitlines() if "ERROR" in line]
            else:
                ledger_json = proc.stdout.split(_LEDGER_MARKER, 1)[1]
                errors = compare(unchanged, load(ledger_json))[0]
    else:
        to_restore = set(changed)
        if "facts.yaml" in changed:
            to_restore.add("names.json")
        _sync_paths(tree, _gate_worker.tree, changed)
        try:
            names_proc = _sync_names(_gate_worker.tree, _base_tree)
            if names_proc is not None and names_proc.returncode != 0:
                output = names_proc.stdout + names_proc.stderr
                errors = [line for line in output.splitlines() if "ERROR" in line]
            else:
                proc = _gate_worker.run()
                if proc.returncode != 0:
                    if _LEDGER_MARKER in proc.stdout:
                        raise RuntimeError(
                            "ledger failed after check passed: "
                            f"{(proc.stdout + proc.stderr)[-3000:]}"
                        )
                    output = proc.stdout + proc.stderr
                    errors = [line for line in output.splitlines() if "ERROR" in line]
                else:
                    ledger_json = proc.stdout.split(_LEDGER_MARKER, 1)[1]
                    errors = compare(unchanged, load(ledger_json))[0]
        finally:
            _sync_paths(_base_tree, _gate_worker.tree, to_restore)
    assert errors, f"nothing rejects {mutate.__name__}"
    assert any(expected in line for line in errors), errors
