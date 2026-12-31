"""Unit tests for OpenBao auto-unseal backoff script."""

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
    op_exit_code: int = 0,
    wan_mode: str = "fail_first_n",
    wan_probe_interval_sec: int = 5,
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
if [ "{op_exit_code}" -ne 0 ]; then
  exit "{op_exit_code}"
fi
printf '%s\\n' "{unseal_key}"
""",
    )
    if wan_mode == "alternate":
        wan_check = 'if [ $((count % 2)) -eq 0 ]; then exit 6; fi; exit 0'
    else:
        wan_check = f'if [ "$count" -le {wan_fail_count} ]; then exit 6; fi; exit 0'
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
    {wan_check}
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
            "UNSEAL_WAN_PROBE_INTERVAL_SEC": str(wan_probe_interval_sec),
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


def test_openbao_unseal_wan_down_polls_fixed_5s_with_zero_op_calls(tmp_path: Path) -> None:
    state = _FakeBaoState(initialized=True, sealed=True, expected_key="unused")
    server, url = _start_fake_bao(state)
    try:
        env, sleep_log, op_log, _ = _make_stub_env(
            tmp_path, url, wan_fail_count=10, max_attempts=6
        )
        res = subprocess.run(["bash", str(SCRIPT)], env=env, capture_output=True, text=True)
        assert res.returncode == 1
        assert not op_log.exists()
        assert sleep_log.read_text(encoding="utf-8").splitlines() == ["5", "5", "5", "5", "5"]
    finally:
        server.shutdown()


def test_openbao_unseal_20_failed_probes_then_unseals_next_probe_no_secret_leak(
    tmp_path: Path,
) -> None:
    secret_key = "dummy-share-never-print"
    token_val = "dummy-token-never-print"
    state = _FakeBaoState(initialized=True, sealed=True, expected_key=secret_key)
    server, url = _start_fake_bao(state)
    try:
        env, sleep_log, op_log, _ = _make_stub_env(
            tmp_path,
            url,
            wan_fail_count=20,
            unseal_key=secret_key,
            token_value=token_val,
        )
        res = subprocess.run(["bash", str(SCRIPT)], env=env, capture_output=True, text=True)
        assert res.returncode == 0, res.stderr
        assert state.sealed is False
        assert state.unseal_calls == 1
        assert sleep_log.read_text(encoding="utf-8").splitlines() == ["5"] * 20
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
        ("UNSEAL_WAN_PROBE_INTERVAL_SEC", "0"),
        ("UNSEAL_BACKOFF_INITIAL_SEC", "0"),
        ("UNSEAL_BACKOFF_MULTIPLIER", "0"),
        ("UNSEAL_BACKOFF_CAP_SEC", "abc"),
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


def test_openbao_unseal_accepts_alternative_valid_quota_schedule(tmp_path: Path) -> None:
    state = _FakeBaoState(initialized=True, sealed=False, expected_key="unused")
    server, url = _start_fake_bao(state)
    try:
        env, _, op_log, _ = _make_stub_env(tmp_path, url)
        env["UNSEAL_WAN_PROBE_INTERVAL_SEC"] = "3"
        env["UNSEAL_BACKOFF_INITIAL_SEC"] = "2"
        env["UNSEAL_BACKOFF_MULTIPLIER"] = "3"
        env["UNSEAL_BACKOFF_CAP_SEC"] = "1500"
        res = subprocess.run(["bash", str(SCRIPT)], env=env, capture_output=True, text=True)
        assert res.returncode == 0, res.stderr
        assert not op_log.exists()
    finally:
        server.shutdown()


def test_openbao_unseal_op_read_failures_backoff_to_1200_seconds(tmp_path: Path) -> None:
    state = _FakeBaoState(initialized=True, sealed=True, expected_key="unused")
    server, url = _start_fake_bao(state)
    try:
        env, sleep_log, op_log, _ = _make_stub_env(
            tmp_path, url, wan_fail_count=0, op_exit_code=1, max_attempts=10
        )
        res = subprocess.run(["bash", str(SCRIPT)], env=env, capture_output=True, text=True)
        assert res.returncode == 1
        assert len(op_log.read_text(encoding="utf-8").splitlines()) == 10
        sleeps = sleep_log.read_text(encoding="utf-8").splitlines()
        assert sleeps == ["5", "10", "20", "40", "80", "160", "320", "640", "1200"]
    finally:
        server.shutdown()


def test_openbao_unseal_flapping_wan_never_exceeds_10_op_reads_per_hour(tmp_path: Path) -> None:
    state = _FakeBaoState(initialized=True, sealed=True, expected_key="unused")
    server, url = _start_fake_bao(state)
    try:
        env, sleep_log, op_log, _ = _make_stub_env(
            tmp_path, url, wan_mode="alternate", op_exit_code=1, max_attempts=40
        )
        res = subprocess.run(["bash", str(SCRIPT)], env=env, capture_output=True, text=True)
        assert res.returncode == 1
        sleeps = [int(s) for s in sleep_log.read_text(encoding="utf-8").splitlines()]
        op_calls = len(op_log.read_text(encoding="utf-8").splitlines())
        # Odd attempts reach op (and double delay); even attempts fail WAN (sleep 5s, keep delay).
        elapsed = 0
        op_calls_within_hour = 0
        for idx, dur in enumerate(sleeps, start=1):
            if idx % 2 == 1:
                op_calls_within_hour += 1
            elapsed += dur
            if elapsed >= 3600:
                break
        assert op_calls_within_hour <= 10
        assert op_calls <= 20
        assert 1200 in sleeps
    finally:
        server.shutdown()


def test_playbook_unseal_env_overwrites_legacy_file_with_5s_probe(tmp_path: Path) -> None:
    pb = yaml.safe_load((ROOT / "hosts" / "dokploy00" / "playbook.yml").read_text(encoding="utf-8"))
    unseal_task = next(
        t
        for t in pb[0]["tasks"]
        if isinstance(t.get("ansible.builtin.copy"), dict)
        and t["ansible.builtin.copy"].get("dest") == "/etc/openbao/unseal.env"
    )
    copy_args = unseal_task["ansible.builtin.copy"]
    assert copy_args.get("force", True) is True
    assert "Restart infra3-openbao-unseal" in unseal_task.get("notify", "")
    rendered_content = copy_args["content"].replace("{{ bao_port }}", "8200")
    assert "UNSEAL_WAN_PROBE_INTERVAL_SEC=5" in rendered_content

    dest = tmp_path / "unseal.env"
    dest.write_text(
        "OPENBAO_ADDR=http://127.0.0.1:8200\n"
        "UNSEAL_BACKOFF_INITIAL_SEC=5\n"
        "UNSEAL_BACKOFF_MULTIPLIER=2\n"
        "UNSEAL_BACKOFF_CAP_SEC=1200\n",
        encoding="utf-8",
    )
    res = subprocess.run(
        [
            "ansible",
            "localhost",
            "-i",
            "localhost,",
            "-c",
            "local",
            "-m",
            "ansible.builtin.copy",
            "-a",
            json.dumps(
                {
                    "dest": str(dest),
                    "mode": "0600",
                    "content": rendered_content,
                }
            ),
        ],
        capture_output=True,
        text=True,
    )
    assert res.returncode == 0, res.stdout + res.stderr
    assert "UNSEAL_WAN_PROBE_INTERVAL_SEC=5" in dest.read_text(encoding="utf-8")


def _shell_expands(script: str, name: str) -> bool:
    """True when a line that is not a comment expands `$name` or `${name...}` itself."""
    expansion = re.compile(rf"\$(?:\{{[#!]?)?{re.escape(name)}(?![A-Za-z0-9_])")
    code = (line for line in script.splitlines() if not line.lstrip().startswith("#"))
    return any(expansion.search(line) for line in code)


def test_shell_expands_wants_the_whole_name_in_code() -> None:
    assert all(_shell_expands(x, "KEY") for x in ('a="${KEY:-1}"', "echo $KEY", "n=${#KEY}"))
    others = ("echo $KEY_FILE", "x=${MY_KEY}", "# uses $KEY", "KEY=1", "echo KEY")
    assert not any(_shell_expands(x, "KEY") for x in others)


def test_every_key_the_playbook_writes_to_unseal_env_is_read_by_the_script() -> None:
    """Replaces the retired env_ir unseal.env drift gate: a written key nobody reads is dead."""
    pb = yaml.safe_load((ROOT / "hosts" / "dokploy00" / "playbook.yml").read_text(encoding="utf-8"))
    task = next(
        t
        for t in pb[0]["tasks"]
        if isinstance(t.get("ansible.builtin.copy"), dict)
        and t["ansible.builtin.copy"].get("dest") == "/etc/openbao/unseal.env"
    )
    keys = {
        line.split("=", 1)[0].strip()
        for line in task["ansible.builtin.copy"]["content"].splitlines()
        if "=" in line and not line.lstrip().startswith("#")
    }
    script = (ROOT / "scripts" / "openbao_unseal.sh").read_text(encoding="utf-8")
    assert keys and [k for k in sorted(keys) if not _shell_expands(script, k)] == []
