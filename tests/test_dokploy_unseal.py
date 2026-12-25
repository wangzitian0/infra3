"""Unit tests for OpenBao auto-unseal backoff script and Wave 2 host playbooks."""

from __future__ import annotations

import json
import os
import re
import stat
import subprocess
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Any

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "openbao_unseal.sh"


class _FakeBaoState:
    def __init__(self, *, initialized: bool, sealed: bool, expected_key: str) -> None:
        self.initialized = initialized
        self.sealed = sealed
        self.expected_key = expected_key
        self.unseal_calls = 0


def _start_fake_bao(state: _FakeBaoState) -> tuple[HTTPServer, str]:
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802
            if self.path == "/v1/sys/seal-status":
                body = json.dumps(
                    {"initialized": state.initialized, "sealed": state.sealed}
                ).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(body)
                return
            self.send_response(404)
            self.end_headers()

        def do_POST(self) -> None:  # noqa: N802
            if self.path == "/v1/sys/unseal":
                length = int(self.headers.get("Content-Length", "0"))
                payload = json.loads(self.rfile.read(length).decode())
                state.unseal_calls += 1
                if payload.get("key") == state.expected_key:
                    state.sealed = False
                body = json.dumps({"sealed": state.sealed}).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(body)
                return
            self.send_response(404)
            self.end_headers()

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

    server = HTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    host, port = server.server_address
    return server, f"http://{host}:{port}"


def _write_exec(path: Path, body: str) -> Path:
    path.write_text(body, encoding="utf-8")
    path.chmod(0o755)
    return path


def _make_stub_env(
    tmp_path: Path,
    bao_url: str,
    *,
    wan_fail_count: int = 0,
    unseal_key: str = "dummy-share-value",
    token_value: str = "dummy-sa-token",
    max_attempts: int = 0,
) -> tuple[dict[str, str], Path, Path, Path]:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir(exist_ok=True)
    sleep_log = tmp_path / "sleep.log"
    op_log = tmp_path / "op.log"
    wan_counter = tmp_path / "wan.count"
    token_file = tmp_path / "op.token"
    if token_value:
        token_file.write_text(token_value + "\n", encoding="utf-8")

    _write_exec(
        bin_dir / "sleep",
        f'#!/bin/bash\necho "$1" >> "{sleep_log}"\n',
    )
    _write_exec(
        bin_dir / "op",
        f"""#!/bin/bash
echo "called:$*" >> "{op_log}"
if [ -z "${{OP_SERVICE_ACCOUNT_TOKEN:-}}" ]; then
  exit 9
fi
printf '%s\\n' "{unseal_key}"
""",
    )
    _write_exec(
        bin_dir / "curl",
        f"""#!/bin/bash
for arg in "$@"; do
  if [ "$arg" = "https://wan-probe.invalid" ]; then
    count=0
    if [ -f "{wan_counter}" ]; then
      count="$(cat "{wan_counter}")"
    fi
    count=$((count + 1))
    echo "$count" > "{wan_counter}"
    if [ "$count" -le {wan_fail_count} ]; then
      exit 6
    fi
    exit 0
  fi
done
exec /usr/bin/curl "$@"
""",
    )

    env = dict(os.environ)
    env.update(
        {
            "PATH": f"{bin_dir}:{env['PATH']}",
            "OPENBAO_ADDR": bao_url,
            "OP_SERVICE_ACCOUNT_TOKEN_FILE": str(token_file),
            "OP_VAULT_PROD_NAME": "infra3-prod",
            "OP_BIN": str(bin_dir / "op"),
            "SLEEP_BIN": str(bin_dir / "sleep"),
            "UNSEAL_WAN_PROBE_URL": "https://wan-probe.invalid",
            "UNSEAL_BACKOFF_INITIAL_SEC": "5",
            "UNSEAL_BACKOFF_MULTIPLIER": "2",
            "UNSEAL_BACKOFF_CAP_SEC": "1200",
            "UNSEAL_LOCAL_WAIT_ATTEMPTS": "2",
            "UNSEAL_LOCAL_WAIT_SEC": "0",
            "UNSEAL_MAX_ATTEMPTS": str(max_attempts),
        }
    )
    return env, sleep_log, op_log, token_file


def test_openbao_unseal_script_is_executable() -> None:
    mode = SCRIPT.stat().st_mode
    assert mode & stat.S_IXUSR


@pytest.mark.parametrize(
    ("initialized", "sealed"),
    [(False, True), (True, False)],
)
def test_openbao_unseal_skips_op_when_uninitialized_or_unsealed(
    tmp_path: Path, initialized: bool, sealed: bool
) -> None:
    state = _FakeBaoState(initialized=initialized, sealed=sealed, expected_key="dummy-share-value")
    server, url = _start_fake_bao(state)
    try:
        env, sleep_log, op_log, _ = _make_stub_env(tmp_path, url)
        res = subprocess.run(["bash", str(SCRIPT)], env=env, capture_output=True, text=True)
        assert res.returncode == 0, res.stderr
        assert not op_log.exists()
        assert not sleep_log.exists()
        assert state.unseal_calls == 0
    finally:
        server.shutdown()


def test_openbao_unseal_exponential_backoff_and_no_secret_leak(tmp_path: Path) -> None:
    secret_key = "dummy-share-never-print"
    token_val = "dummy-token-never-print"
    state = _FakeBaoState(initialized=True, sealed=True, expected_key=secret_key)
    server, url = _start_fake_bao(state)
    try:
        env, sleep_log, op_log, _ = _make_stub_env(
            tmp_path,
            url,
            wan_fail_count=3,
            unseal_key=secret_key,
            token_value=token_val,
        )
        res = subprocess.run(["bash", str(SCRIPT)], env=env, capture_output=True, text=True)
        assert res.returncode == 0, res.stderr
        assert state.sealed is False
        assert state.unseal_calls == 1
        assert sleep_log.read_text(encoding="utf-8").splitlines() == ["5", "10", "20"]
        assert op_log.read_text(encoding="utf-8").splitlines() == [
            "called:read op://infra3-prod/openbao-unseal/unseal_key"
        ]
        combined = res.stdout + res.stderr
        assert secret_key not in combined
        assert token_val not in combined
    finally:
        server.shutdown()


@pytest.mark.parametrize(
    ("var_name", "bad_value"),
    [
        ("UNSEAL_BACKOFF_INITIAL_SEC", "4"),
        ("UNSEAL_BACKOFF_MULTIPLIER", "1"),
        ("UNSEAL_BACKOFF_CAP_SEC", "600"),
    ],
)
def test_openbao_unseal_rejects_weak_backoff_parameters(
    tmp_path: Path, var_name: str, bad_value: str
) -> None:
    env, _, _, _ = _make_stub_env(tmp_path, "http://127.0.0.1:1")
    env[var_name] = bad_value
    res = subprocess.run(["bash", str(SCRIPT)], env=env, capture_output=True, text=True)
    assert res.returncode == 2
    assert var_name in res.stderr


def test_openbao_unseal_caps_backoff_at_1200_seconds(tmp_path: Path) -> None:
    state = _FakeBaoState(initialized=True, sealed=True, expected_key="unused")
    server, url = _start_fake_bao(state)
    try:
        env, sleep_log, op_log, _ = _make_stub_env(
            tmp_path, url, wan_fail_count=20, max_attempts=10
        )
        res = subprocess.run(["bash", str(SCRIPT)], env=env, capture_output=True, text=True)
        assert res.returncode == 1
        assert not op_log.exists()
        sleeps = sleep_log.read_text(encoding="utf-8").splitlines()
        assert sleeps == ["5", "10", "20", "40", "80", "160", "320", "640", "1200"]
    finally:
        server.shutdown()


def test_wave2_host_playbooks_static_invariants() -> None:
    hardcoded_ip_re = re.compile(r"\b(?:10\.73\.\d+\.\d+|192\.168\.\d+\.\d+|100\.\d+\.\d+\.\d+)\b")
    for pb_path in sorted((ROOT / "hosts").rglob("*.yml")):
        raw = pb_path.read_text(encoding="utf-8")
        assert "1password/connect" not in raw.lower(), f"Connect ref in {pb_path}"
        assert not hardcoded_ip_re.search(raw), f"Hardcoded IP in {pb_path}"
        data = yaml.safe_load(raw)
        assert data is not None
        tasks = data[0]["tasks"] if isinstance(data, list) and "tasks" in data[0] else data
        assert isinstance(tasks, list)
        for task in tasks:
            if not isinstance(task, dict):
                continue
            shell_cmd = task.get("ansible.builtin.shell")
            if isinstance(shell_cmd, str) and "pipefail" in shell_cmd:
                args = task.get("args") or {}
                assert args.get("executable") == "/bin/bash", (
                    f"{pb_path}: pipefail task {task.get('name')!r} missing /bin/bash"
                )
