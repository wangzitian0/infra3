"""SHA-256-cached black-box probes for host runtime guards and OpenBao unseal."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Any

__all__ = ["probe_circuit_breaker_scripts", "probe_openbao_unseal_behavior"]

_UNSEAL_PROBE_CACHE: dict[str, list[str]] = {}


def _make_unseal_probe_handler(state: dict[str, Any], op_log: Path) -> type[BaseHTTPRequestHandler]:
    def _count_op() -> int:
        if not op_log.is_file():
            return 0
        return len([ln for ln in op_log.read_text(encoding="utf-8").splitlines() if ln.strip()])

    class _Handler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:
            del format, args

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


def probe_openbao_unseal_behavior(script_path: Path) -> list[str]:
    """Run scripts/openbao_unseal.sh against a loopback mock simulating 4 WAN outages."""
    with tempfile.TemporaryDirectory() as tmp:
        tdir = Path(tmp)
        token_file = tdir / "op.token"
        token_file.write_text("test-op-token\n", encoding="utf-8")
        op_log = tdir / "op.log"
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
                "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
                "HOME": tmp,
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
