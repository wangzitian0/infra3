"""SHA-256-cached black-box probes for host runtime guards and OpenBao unseal."""

from __future__ import annotations

import contextlib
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

_THIS_FILE_SHA256 = hashlib.sha256(Path(__file__).read_bytes()).hexdigest()
_CACHE_SCHEMA_VERSION = 1
_POLICY_PROBE_CACHE: dict[tuple[str, ...], tuple[dict[str, int], dict[str, str], list[str]]] = {}
_TOOLS_OK_CACHE: dict[tuple[Any, ...], bool] = {}


def _tool_identity(names: tuple[str, ...], path_str: str) -> tuple[tuple[str, str, int, int], ...]:
    """Return (name, realpath, mtime_ns, size) for each tool resolved on `path_str`."""
    import shutil

    out: list[tuple[str, str, int, int]] = []
    for name in names:
        found = shutil.which(name, path=path_str)
        if not found:
            out.append((name, "", 0, 0))
            continue
        real = os.path.realpath(found)
        try:
            st = os.stat(real)
            out.append((name, real, st.st_mtime_ns, st.st_size))
        except OSError:
            out.append((name, real, 0, 0))
    return tuple(out)


def _disk_cache_path(namespace: str, key_obj: Any) -> Path | None:
    raw_dir = os.environ.get("INFRA3_PROBE_CACHE_DIR", "").strip()
    if not raw_dir:
        return None
    payload = json.dumps(
        {"v": _CACHE_SCHEMA_VERSION, "ns": namespace, "key": key_obj},
        sort_keys=True,
    ).encode("utf-8")
    digest = hashlib.sha256(payload).hexdigest()
    return Path(raw_dir) / f"{namespace}_{digest}.json"


def _disk_cache_get(namespace: str, key_obj: Any) -> tuple[bool, Any]:
    path = _disk_cache_path(namespace, key_obj)
    if path is None or not path.is_file():
        return False, None
    try:
        doc = json.loads(path.read_text(encoding="utf-8"))
        if (
            isinstance(doc, dict)
            and doc.get("v") == _CACHE_SCHEMA_VERSION
            and doc.get("ns") == namespace
            and "value" in doc
        ):
            return True, doc["value"]
    except (OSError, json.JSONDecodeError, ValueError, KeyError, TypeError):
        return False, None
    return False, None


def _disk_cache_put(namespace: str, key_obj: Any, value: Any) -> None:
    path = _disk_cache_path(namespace, key_obj)
    if path is None:
        return
    tmp_name = ""
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        with tempfile.NamedTemporaryFile(
            "w", dir=path.parent, suffix=".tmp", delete=False, encoding="utf-8"
        ) as fh:
            tmp_name = fh.name
            json.dump({"v": _CACHE_SCHEMA_VERSION, "ns": namespace, "value": value}, fh)
            fh.flush()
        os.replace(tmp_name, path)
    except OSError:
        if tmp_name:
            # Best-effort cleanup of an uncommitted cache temp file.
            with contextlib.suppress(OSError):
                os.unlink(tmp_name)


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
    path_str = env.get("PATH", "")
    cache_key = (path_str, _tool_identity(("bash", "python3", "curl"), path_str))
    if _TOOLS_OK_CACHE.get(cache_key):
        return []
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
    if not failed:
        _TOOLS_OK_CACHE[cache_key] = True
    return failed


def probe_openbao_unseal_behavior(script_path: Path) -> list[str]:
    """Run scripts/openbao_unseal.sh against a loopback mock simulating 4 WAN outages."""
    probe_path = _probe_path()
    disk_key = (
        _THIS_FILE_SHA256,
        _file_digest(script_path),
        _tool_identity(("bash", "python3", "curl"), probe_path),
    )
    hit, cached_val = _disk_cache_get("unseal", disk_key)
    if hit and cached_val == []:
        return []
    with tempfile.TemporaryDirectory() as tmp:
        tdir = Path(tmp)
        token_file = tdir / "op.token"
        token_file.write_text("test-op-token\n", encoding="utf-8")
        op_log = tdir / "op.log"
        base_env = {"PATH": probe_path, "HOME": tmp}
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
        thread = threading.Thread(
            target=server.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True
        )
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
    if not errs:
        _disk_cache_put("unseal", disk_key, [])
    return errs


def _run_cmd(
    cmd: list[str], *, timeout: int = 15, check: bool = False, **kw: Any
) -> subprocess.CompletedProcess[str]:
    kw.setdefault("env", {**os.environ, "PATH": _probe_path()})
    return subprocess.run(cmd, capture_output=True, text=True, check=check, timeout=timeout, **kw)


def probe_circuit_breaker_scripts(guard_sh: Path) -> dict[str, bool]:
    """Run runtime_guards.sh in an isolated temp dir (black-box I/O)."""
    probe_path = _probe_path()
    disk_key = (
        _THIS_FILE_SHA256,
        _file_digest(guard_sh),
        _tool_identity(("bash",), probe_path),
    )
    hit, cached_val = _disk_cache_get("circuit_breaker", disk_key)
    if hit and isinstance(cached_val, dict) and cached_val and all(cached_val.values()):
        return {str(k): bool(v) for k, v in cached_val.items()}
    retired_keys = {"arp_conflicts", "open_breakers", "retry_errors"}
    required_keys = {
        "generated_at_unix",
        "host",
        "disk_pct",
        "oom_count",
        "daily_backup_age_hours",
        "weekly_backup_age_hours",
        "unhealthy_containers",
        "running_containers",
        "cf_rescue_ok",
        "ts_rescue_ok",
    }
    with tempfile.TemporaryDirectory() as tmp:
        tdir = Path(tmp)
        home_dir = tdir / "home"
        (home_dir / ".run").mkdir(parents=True)
        bin_dir = tdir / "bin"
        bin_dir.mkdir()
        docker_log = tdir / "docker.log"
        docker_stub = bin_dir / "docker"
        docker_stub.write_text(
            f"#!/bin/sh\necho \"$*\" >> {str(docker_log)!r}\n"
            'if [ "$1" = "info" ]; then exit 0; fi\n'
            'if [ "$1" = "image" ] && [ "$2" = "prune" ]; then exit 0; fi\n'
            "exit 0\n",
            encoding="utf-8",
        )
        docker_stub.chmod(0o755)
        for stub_name in ("podman", "journalctl"):
            stub_path = bin_dir / stub_name
            stub_path.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            stub_path.chmod(0o755)
        systemctl_stub = bin_dir / "systemctl"
        systemctl_stub.write_text(
            "#!/bin/sh\n"
            'if [ "$1" = "--failed" ]; then '
            'echo "infra3-test.service loaded failed failed test"; fi\n'
            "exit 0\n",
            encoding="utf-8",
        )
        systemctl_stub.chmod(0o755)
        stub_env = {
            **os.environ,
            "HOME": str(home_dir),
            "XDG_CONFIG_HOME": str(home_dir / ".config"),
            "XDG_DATA_HOME": str(home_dir / ".local" / "share"),
            "XDG_RUNTIME_DIR": str(home_dir / ".run"),
            "PATH": f"{bin_dir}{os.pathsep}{_probe_path()}",
        }

        r_hi = subprocess.run(
            ["bash", str(guard_sh), "--check-storage", "--mock-pct", "90"],
            env=stub_env, capture_output=True, text=True, check=False, timeout=15,
        )
        hi_log = docker_log.read_text(encoding="utf-8") if docker_log.is_file() else ""
        docker_log.unlink(missing_ok=True)
        r_lo = subprocess.run(
            ["bash", str(guard_sh), "--check-storage", "--mock-pct", "40"],
            env=stub_env, capture_output=True, text=True, check=False, timeout=15,
        )
        lo_log = docker_log.read_text(encoding="utf-8") if docker_log.is_file() else ""
        storage_prune_ok = (
            r_hi.returncode == 0
            and "STATUS=PRUNE " in r_hi.stdout
            and "image prune -a -f --filter until=72h" in hi_log
            and r_lo.returncode == 0
            and "STATUS=OK " in r_lo.stdout
            and "prune" not in lo_log
        )

        mount_snap = tdir / "mount_snap.json"
        r_mnt = _run_cmd([
            "bash", str(guard_sh), "--mock-pct", "20", "--path", "/srv/test",
            "--require-mountpoint", "--mock-unmounted", "--no-backup",
            "--snapshot-out", str(mount_snap),
        ], env=stub_env)
        mount_ok = False
        if r_mnt.returncode == 0 and mount_snap.is_file():
            mdoc = json.loads(mount_snap.read_text(encoding="utf-8"))
            mount_ok = "mount:/srv/test:unmounted" in (mdoc.get("unhealthy_containers") or [])

        sysd_snap = tdir / "sysd_snap.json"
        r_sysd = subprocess.run(
            [
                "bash", str(guard_sh), "--mock-pct", "20", "--no-backup",
                "--check-systemd", "--snapshot-out", str(sysd_snap),
            ],
            env=stub_env, capture_output=True, text=True, check=False, timeout=15,
        )
        systemd_ok = False
        if r_sysd.returncode == 0 and sysd_snap.is_file():
            ydoc = json.loads(sysd_snap.read_text(encoding="utf-8"))
            systemd_ok = "systemd:infra3-test.service" in (ydoc.get("unhealthy_containers") or [])

        snap_file = tdir / "snap.json"
        r_snap = _run_cmd([
            "bash", str(guard_sh), "--mock-pct", "20", "--no-backup",
            "--snapshot-out", str(snap_file),
        ], env=stub_env)
        snap_ok = False
        if r_snap.returncode == 0 and snap_file.is_file():
            sdoc = json.loads(snap_file.read_text(encoding="utf-8"))
            snap_ok = required_keys <= set(sdoc) and not (retired_keys & set(sdoc))
    res = {
        "storage_prune_ok": storage_prune_ok,
        "mount_ok": mount_ok,
        "systemd_ok": systemd_ok,
        "snap_ok": snap_ok,
    }
    if all(res.values()):
        _disk_cache_put("circuit_breaker", disk_key, res)
    return res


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
    digests = (_file_digest(backup_sh), _file_digest(guard_sh))
    if digests == ("", ""):
        return {}, {}, []
    probe_path = _probe_path()
    key = (*digests, probe_path)
    if key in _POLICY_PROBE_CACHE:
        cached_vals, cached_srcs, cached_errs = _POLICY_PROBE_CACHE[key]
        return dict(cached_vals), dict(cached_srcs), list(cached_errs)
    disk_key = (_THIS_FILE_SHA256, *digests, _tool_identity(("bash",), probe_path))
    hit, cached_val = _disk_cache_get("policy_facts", disk_key)
    if hit and isinstance(cached_val, list) and len(cached_val) == 2:
        cvals, csrcs = cached_val
        if isinstance(cvals, dict) and isinstance(csrcs, dict) and cvals:
            _POLICY_PROBE_CACHE[key] = (dict(cvals), dict(csrcs), [])
            return dict(cvals), dict(csrcs), []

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

    _POLICY_PROBE_CACHE[key] = (dict(vals), dict(srcs), list(errs))
    if not errs and vals:
        _disk_cache_put("policy_facts", disk_key, [vals, srcs])
    return vals, srcs, errs
