"""SHA-256-cached black-box probes for host runtime guards and OpenBao unseal."""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
import tempfile
import threading
from functools import cache
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Any

__all__ = [
    "probe_circuit_breaker_scripts",
    "PROBE_CANNOT_RUN",
    "probe_openbao_unseal_behavior",
    "probe_runtime_policy_facts",
]

_POLICY_PROBE_CACHE: dict[tuple[str, ...], tuple[dict[str, int], dict[str, str], list[str]]] = {}


def _make_unseal_probe_handler(state: dict[str, Any], op_log: Path) -> type[BaseHTTPRequestHandler]:
    def _count_op() -> int:
        if not op_log.is_file():
            return 0
        return len([ln for ln in op_log.read_text(encoding="utf-8").splitlines() if ln.strip()])

    class _Handler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:
            return

        def _send_json(self, code: int, payload: dict[str, Any]) -> None:
            raw = json.dumps(payload).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def do_HEAD(self) -> None:
            if self.path != "/wan":
                self.send_response(404)
                self.end_headers()
                return
            state["wan_calls"] += 1
            if state["wan_calls"] <= 4:
                state["op_during_wan_down"] = max(state["op_during_wan_down"], _count_op())
                self.send_response(503)
            else:
                self.send_response(200)
            self.end_headers()

        def do_GET(self) -> None:
            if self.path == "/v1/sys/seal-status":
                self._send_json(200, {"initialized": True, "sealed": not state["unsealed"]})
                return
            self.do_HEAD()

        def do_POST(self) -> None:
            clen = int(self.headers.get("Content-Length") or "0")
            if clen > 0:
                self.rfile.read(clen)
            if self.path == "/v1/sys/unseal":
                state["unsealed"] = True
                self._send_json(200, {"initialized": True, "sealed": False})
                return
            self._send_json(404, {"error": "not found"})

    return _Handler


# A probe that could not run says nothing about the script it probes. Its errors start with this.
PROBE_CANNOT_RUN = "cannot tell"


@cache
def _interpreter_dir() -> tempfile.TemporaryDirectory[str]:
    """A directory that holds only `python3`, linked to the interpreter below this venv."""
    box = tempfile.TemporaryDirectory(prefix="probe-python-")
    os.symlink(os.path.realpath(sys.executable), os.path.join(box.name, "python3"))
    return box


def _probe_path() -> str:
    """PATH for a probe child, with a `python3` that starts first.

    A version-manager shim for `python3` can refuse to start under the throwaway HOME of a probe.
    The venv of the verifier stays off the path: its packages are not on the probed host.
    """
    inherited = os.environ.get("PATH", "/usr/bin:/bin")
    return os.pathsep.join([_interpreter_dir().name, inherited])


def _tools_that_do_not_run(env: dict[str, str]) -> list[str]:
    """Run each tool that the unseal script needs, in the environment of the probe."""
    failed: list[str] = []
    for name, args in (("bash", ["-c", ":"]), ("python3", ["-c", ""]), ("curl", ["--version"])):
        try:
            proc = subprocess.run(
                [name, *args], env=env, capture_output=True, text=True, check=False, timeout=10
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            failed.append(f"{name}: {type(exc).__name__}")
            continue
        if proc.returncode != 0:
            lines = (proc.stderr or proc.stdout).strip().splitlines()
            failed.append(f"{name} exited {proc.returncode}: {lines[0][:160] if lines else ''}")
    return failed


def probe_openbao_unseal_behavior(script_path: Path) -> list[str]:
    """Run scripts/openbao_unseal.sh against a loopback mock simulating 4 WAN outages."""
    with tempfile.TemporaryDirectory() as tmp:
        tdir = Path(tmp)
        token_file = tdir / "op.token"
        token_file.write_text("test-op-token\n", encoding="utf-8")
        op_log = tdir / "op.log"
        base_env = {"PATH": _probe_path(), "HOME": tmp}
        broken = _tools_that_do_not_run(base_env)
        if broken:
            return [f"{PROBE_CANNOT_RUN}: the unseal probe could not run ({'; '.join(broken)})"]
        fake_op = tdir / "fake_op"
        fake_op.write_text(
            f'#!/usr/bin/env bash\necho "$*" >> "{op_log}"\necho "test-unseal-share"\n',
            encoding="utf-8",
        )
        fake_op.chmod(0o755)
        state: dict[str, Any] = {"unsealed": False, "wan_calls": 0, "op_during_wan_down": 0}
        server = HTTPServer(("127.0.0.1", 0), _make_unseal_probe_handler(state, op_log))
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            env = {
                **base_env,
                "OPENBAO_ADDR": f"http://127.0.0.1:{port}",
                "UNSEAL_WAN_PROBE_URL": f"http://127.0.0.1:{port}/wan",
                "OP_SERVICE_ACCOUNT_TOKEN_FILE": str(token_file),
                "OP_BIN": str(fake_op),
                "OP_CALL_LOG": str(op_log),
                "SLEEP_BIN": "true",
            }
            proc = subprocess.run(
                ["bash", str(script_path)],
                env=env,
                capture_output=True,
                text=True,
                check=False,
                timeout=10,
            )
        except subprocess.TimeoutExpired:
            return ["openbao_unseal_probe_timeout"]
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=2)
        total_op = (
            len([ln for ln in op_log.read_text(encoding="utf-8").splitlines() if ln.strip()])
            if op_log.is_file()
            else 0
        )
    errs: list[str] = []
    if proc.returncode != 0 or not state["unsealed"]:
        errs.append(f"unseal_failed(rc={proc.returncode},unsealed={state['unsealed']})")
    if state["wan_calls"] < 5:
        errs.append(f"retry_aborted_during_wan_outage(wan_calls={state['wan_calls']})")
    if state["op_during_wan_down"] > 0:
        errs.append(f"op_called_while_wan_down(count={state['op_during_wan_down']})")
    if total_op != 1:
        errs.append(f"unexpected_op_call_count(total_op={total_op})")
    return errs


def _run_cmd(
    cmd: list[str], *, timeout: int = 15, check: bool = False, **kw: Any
) -> subprocess.CompletedProcess[str]:
    kw.setdefault("env", {**os.environ, "PATH": _probe_path()})
    return subprocess.run(cmd, capture_output=True, text=True, check=check, timeout=timeout, **kw)


def probe_circuit_breaker_scripts(
    guard_sh: Path, guardian_py: Path
) -> dict[str, bool]:
    """Run runtime_guards.sh and bot_os_guardian.py in an isolated temp dir (black-box I/O)."""
    with tempfile.TemporaryDirectory() as tmp:
        tdir = Path(tmp)
        halt_flag = tdir / "halt.flag"
        r_hi = _run_cmd(
            ["bash", str(guard_sh), "--check-storage", "--mock-pct", "90", "--halt-flag",
             str(halt_flag)]
        )
        created = r_hi.returncode == 0 and halt_flag.is_file()
        r_lo = _run_cmd(
            ["bash", str(guard_sh), "--check-storage", "--mock-pct", "40", "--halt-flag",
             str(halt_flag)]
        )
        storage_toggle_ok = created and r_lo.returncode == 0 and not halt_flag.exists()

        neigh = tdir / "neigh.txt"
        neigh.write_text(
            "198.51.100.10 dev eth0 lladdr aa:bb:cc:dd:ee:01 REACHABLE\n"
            "198.51.100.10 dev eth0 lladdr aa:bb:cc:dd:ee:02 STALE\n",
            encoding="utf-8",
        )
        r_arp = _run_cmd(["bash", str(guard_sh), "--check-arp", "--neigh-file", str(neigh)])
        arp_ok = r_arp.returncode == 0 and "ARP_CONFLICTS=1" in r_arp.stdout

        g_state = tdir / "guardian.json"
        for _ in range(3):
            _run_cmd([
                sys.executable, str(guardian_py), "--state-file", str(g_state),
                "record-error", "--task", "t", "--error", "boom",
            ])
        snap_file = tdir / "snap.json"
        r_snap = _run_cmd([
            "bash", str(guard_sh), "--mock-pct", "20", "--no-backup",
            "--guardian-state-file", str(g_state), "--snapshot-out", str(snap_file),
        ])
        snap_ok = (
            r_snap.returncode == 0
            and snap_file.is_file()
            and json.loads(snap_file.read_text(encoding="utf-8")).get("open_breakers") == 1
        )
    return {"storage_toggle_ok": storage_toggle_ok, "arp_ok": arp_ok, "snap_ok": snap_ok}


def _file_digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest() if path.is_file() else ""


def _parse_kv_policy_stdout(
    text: str, src: str, out: dict[str, int], srcs: dict[str, str], errs: list[str]
) -> None:
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or "=" not in line:
            continue
        k, v = line.split("=", 1)
        ku = k.strip().upper()
        try:
            val = int(v.strip())
        except ValueError:
            errs.append(f"{src}: non-integer policy value for {ku}: {v.strip()!r}")
            continue
        if ku in out and out[ku] != val:
            errs.append(f"conflicting {ku}: {srcs[ku]}={out[ku]} vs {src}={val}")
        out[ku], srcs[ku] = val, src


def probe_runtime_policy_facts(
    root: Path,
) -> tuple[dict[str, int], dict[str, str], list[str]]:
    """Query live script show-policy/status black-box interfaces (SHA-256 cached)."""
    scripts = root / "scripts"
    backup_sh = scripts / "backup_and_verify.sh"
    guard_sh = scripts / "runtime_guards.sh"
    guardian_py = scripts / "bot_os_guardian.py"
    key = (_file_digest(backup_sh), _file_digest(guard_sh), _file_digest(guardian_py))
    if key == ("", "", ""):
        return {}, {}, []
    if key in _POLICY_PROBE_CACHE:
        cached_vals, cached_srcs, cached_errs = _POLICY_PROBE_CACHE[key]
        return dict(cached_vals), dict(cached_srcs), list(cached_errs)

    vals: dict[str, int] = {}
    srcs: dict[str, str] = {}
    errs: list[str] = []
    for path, args in (
        (backup_sh, ["bash", str(backup_sh), "show-policy"]),
        (guard_sh, ["bash", str(guard_sh), "--show-policy"]),
    ):
        if not path.is_file():
            continue
        rel = f"scripts/{path.name}"
        proc = _run_cmd(args)
        if proc.returncode != 0:
            errs.append(f"{rel}: policy probe exited {proc.returncode}: {proc.stderr.strip()}")
            continue
        _parse_kv_policy_stdout(proc.stdout, rel, vals, srcs, errs)

    if guardian_py.is_file():
        rel = f"scripts/{guardian_py.name}"
        with tempfile.TemporaryDirectory() as tmp:
            proc = _run_cmd(
                [sys.executable, str(guardian_py), "--state-file", f"{tmp}/state.json", "status"]
            )
        if proc.returncode != 0:
            errs.append(f"{rel}: status probe exited {proc.returncode}: {proc.stderr.strip()}")
        else:
            try:
                doc = json.loads(proc.stdout)
            except json.JSONDecodeError as exc:
                errs.append(f"{rel}: invalid status JSON: {exc}")
            else:
                for json_key, cfg_key in (
                    ("retry_breaker_limit", "RETRY_BREAKER_LIMIT"),
                    ("egress_recall_delay_sec", "EGRESS_RECALL_DELAY_SEC"),
                ):
                    raw = doc.get(json_key)
                    if isinstance(raw, bool) or not isinstance(raw, int):
                        errs.append(f"{rel}: missing integer {json_key}")
                        continue
                    if cfg_key in vals and vals[cfg_key] != raw:
                        errs.append(
                            f"conflicting {cfg_key}: {srcs[cfg_key]}={vals[cfg_key]} vs {rel}={raw}"
                        )
                    vals[cfg_key], srcs[cfg_key] = raw, rel

    _POLICY_PROBE_CACHE[key] = (dict(vals), dict(srcs), list(errs))
    return vals, srcs, errs
