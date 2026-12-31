"""Tests for hardened source-host ciphertext exports (#361 Slice 3, #363)."""

from __future__ import annotations

import io
import json
import os
import stat
import subprocess
import tarfile
from pathlib import Path

import pytest
import yaml

REPO_ROOT = Path(__file__).resolve().parent.parent
PROD_SCRIPT = REPO_ROOT / "hosts" / "prod00" / "files" / "stream_export.sh"
DATA_SCRIPT = REPO_ROOT / "hosts" / "data00" / "files" / "stream_export.sh"
PROD_PLAYBOOK = REPO_ROOT / "hosts" / "prod00" / "playbook.yml"
DATA_PLAYBOOK = REPO_ROOT / "hosts" / "data00" / "playbook.yml"

FAKE_PUBKEY = "age1" + "0" * 58


def _write_exec(path: Path, body: str) -> Path:
    path.write_text(body, encoding="utf-8")
    path.chmod(path.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    return path


def _make_fake_age(bin_dir: Path) -> Path:
    return _write_exec(
        bin_dir / "age",
        """#!/usr/bin/env bash
set -euo pipefail
if [ "${1:-}" != "-r" ] || [ -z "${2:-}" ]; then
  echo "age stub expected -r <pubkey>" >&2
  exit 2
fi
printf 'FAKEAGE:%s\\n' "$2"
base64 -w 0
printf '\\n'
""",
    )


def _decode_fake_age_tar(ciphertext: bytes, expected_pubkey: str) -> dict[str, bytes]:
    prefix = f"FAKEAGE:{expected_pubkey}\n".encode("ascii")
    assert ciphertext.startswith(prefix), "stdout must be wrapped by fake age ciphertext"
    import base64

    compressed = base64.b64decode(ciphertext[len(prefix) :].strip())
    decomp = subprocess.run(
        ["zstd", "-d", "-q", "-c"],
        input=compressed,
        capture_output=True,
        check=True,
    )
    entries: dict[str, bytes] = {}
    with tarfile.open(fileobj=io.BytesIO(decomp.stdout), mode="r:") as tf:
        for member in tf.getmembers():
            if member.isfile():
                extracted = tf.extractfile(member)
                assert extracted is not None
                name = member.name.removeprefix("./")
                entries[name] = extracted.read()
    return entries


def _base_env(bin_dir: Path, env_file: Path, state_file: Path, **extra: str) -> dict[str, str]:
    env = {
        "PATH": f"{bin_dir}:{os.environ['PATH']}",
        "EXPORT_ENV_FILE": str(env_file),
        "EXPORT_STATE_FILE": str(state_file),
    }
    env.update(extra)
    return env


def test_scripts_pass_bash_n_and_shellcheck() -> None:
    for script in (PROD_SCRIPT, DATA_SCRIPT):
        assert script.is_file()
        assert os.access(script, os.X_OK), f"{script} must be executable"
        res_bn = subprocess.run(["bash", "-n", str(script)], capture_output=True, text=True)
        assert res_bn.returncode == 0, res_bn.stderr
        res_sc = subprocess.run(["shellcheck", str(script)], capture_output=True, text=True)
        assert res_sc.returncode == 0, res_sc.stdout + res_sc.stderr


def test_playbooks_pass_ansible_syntax_check() -> None:
    res = subprocess.run(
        [
            "ansible-playbook",
            "--syntax-check",
            str(PROD_PLAYBOOK),
            str(DATA_PLAYBOOK),
        ],
        capture_output=True,
        text=True,
        cwd=str(REPO_ROOT),
    )
    assert res.returncode == 0, res.stdout + res.stderr


@pytest.mark.parametrize("playbook_path", [PROD_PLAYBOOK, DATA_PLAYBOOK])
def test_playbook_hardens_infra3_export_user_and_keeps_backup_timer(playbook_path: Path) -> None:
    docs = yaml.safe_load(playbook_path.read_text(encoding="utf-8"))
    assert isinstance(docs, list) and len(docs) == 1
    tasks = docs[0]["tasks"]

    apt_packages: list[str] = []
    user_tasks = []
    sudoers_tasks = []
    sshd_tasks = []
    auth_keys_tasks = []
    timer_tasks = []
    for task in tasks:
        if "ansible.builtin.apt" in task:
            apt_packages.extend(task["ansible.builtin.apt"].get("name", []))
        if "ansible.builtin.user" in task:
            u = task["ansible.builtin.user"]
            if u.get("name") == "infra3-export":
                user_tasks.append(u)
        if "ansible.builtin.copy" in task:
            c = task["ansible.builtin.copy"]
            dest = c.get("dest")
            if dest == "/etc/sudoers.d/infra3-export":
                sudoers_tasks.append(c)
            elif dest == "/etc/ssh/sshd_config.d/60-infra3-export.conf":
                sshd_tasks.append(c)
            elif dest == "/etc/ssh/authorized_keys.d/infra3-export":
                auth_keys_tasks.append(c)
        if "ansible.builtin.systemd" in task:
            s = task["ansible.builtin.systemd"]
            if s.get("name") == "infra3-backup-verify.timer":
                timer_tasks.append(s)

    assert "age" in apt_packages
    assert "zstd" in apt_packages

    assert len(user_tasks) == 1
    assert user_tasks[0]["system"] is True
    assert user_tasks[0]["groups"] == []
    assert user_tasks[0]["append"] is False
    assert "docker" not in user_tasks[0]["groups"]

    assert len(auth_keys_tasks) == 1
    assert auth_keys_tasks[0]["force"] is False
    assert auth_keys_tasks[0]["mode"] == "0640"

    assert len(sudoers_tasks) == 1
    assert sudoers_tasks[0]["validate"] == "visudo -cf %s"
    assert sudoers_tasks[0]["mode"] == "0440"
    assert '/usr/local/sbin/infra3-stream-export ""' in sudoers_tasks[0]["content"]
    assert "SSH_ORIGINAL_COMMAND" in sudoers_tasks[0]["content"]

    assert len(sshd_tasks) == 1
    sshd_content = sshd_tasks[0]["content"]
    for directive in (
        "Match User infra3-export",
        "AuthorizedKeysFile /etc/ssh/authorized_keys.d/infra3-export",
        "ForceCommand /usr/bin/sudo -n /usr/local/sbin/infra3-stream-export",
        "PermitTTY no",
        "AllowTcpForwarding no",
        "AllowAgentForwarding no",
        "X11Forwarding no",
        "PermitTunnel no",
    ):
        assert directive in sshd_content

    assert len(timer_tasks) == 1
    assert timer_tasks[0]["enabled"] is False
    assert timer_tasks[0]["state"] == "stopped"


@pytest.mark.parametrize("script", [PROD_SCRIPT, DATA_SCRIPT])
def test_rejects_cli_args_and_disallowed_ssh_original_command(
    script: Path, tmp_path: Path
) -> None:
    env_file = tmp_path / "export.env"
    env_file.write_text(f"BACKUP_AGE_PUBKEY={FAKE_PUBKEY}\n", encoding="utf-8")
    env = _base_env(tmp_path / "empty-bin", env_file, tmp_path / "state.json")

    res_arg = subprocess.run([str(script), "--extra"], env=env, capture_output=True)
    assert res_arg.returncode == 2
    assert res_arg.stdout == b""

    env_cmd = dict(env, SSH_ORIGINAL_COMMAND="id")
    res_cmd = subprocess.run([str(script)], env=env_cmd, capture_output=True)
    assert res_cmd.returncode == 2
    assert res_cmd.stdout == b""


@pytest.mark.parametrize("script", [PROD_SCRIPT, DATA_SCRIPT])
def test_refuses_age_secret_key_in_env_and_file(script: Path, tmp_path: Path) -> None:
    env_file = tmp_path / "export.env"
    state_file = tmp_path / "state.json"

    env_file.write_text(
        f"BACKUP_AGE_PUBKEY={FAKE_PUBKEY}\nEXTRA=AGE-SECRET-KEY-TESTPLACEHOLDER\n",
        encoding="utf-8",
    )
    res_file = subprocess.run(
        [str(script)],
        env=_base_env(tmp_path, env_file, state_file),
        capture_output=True,
    )
    assert res_file.returncode == 1
    assert res_file.stdout == b""

    env_file.write_text(f"BACKUP_AGE_PUBKEY={FAKE_PUBKEY}\n", encoding="utf-8")
    res_env = subprocess.run(
        [str(script)],
        env=_base_env(tmp_path, env_file, state_file, LEAK="AGE-SECRET-KEY-TESTPLACEHOLDER"),
        capture_output=True,
    )
    assert res_env.returncode == 1
    assert res_env.stdout == b""


def _make_fake_prod_docker(bin_dir: Path, docker_log: Path, rows_file: Path) -> None:
    _write_exec(
        bin_dir / "docker",
        f"""#!/usr/bin/env bash
set -euo pipefail
printf '%s\\n' "$*" >> "{docker_log}"
cmd="${{1:-}}"
shift || true
case "$cmd" in
  ps)
    printf 'todo-postgres\\ntodo-redis\\napp-vault-agent-postgres\\n'
    ;;
  run)
    echo "fake-eph-id"
    ;;
  rm)
    exit 0
    ;;
  cp)
    dest="$2"
    printf 'REDIS0011fake-rdb-bytes' > "$dest"
    ;;
  exec)
    if [ "${{1:-}}" = "-i" ]; then
      shift
      cat >/dev/null
      exit 0
    fi
    cname="$1"
    shift
    case "$*" in
      *POSTGRES_USER*)
        printf 'todo'
        ;;
      *POSTGRES_DB*)
        printf 'tododb'
        ;;
      *pg_dump*)
        printf 'CREATE TABLE items (id int);\\n-- dump for %s\\n' "$cname"
        ;;
      *pg_isready*)
        exit 0
        ;;
      *psql*)
        cat "{rows_file}"
        ;;
      *redis-cli*)
        exit 0
        ;;
      *rm*-f*/tmp/infra3-dump.rdb*)
        exit 0
        ;;
      *)
        echo "unexpected docker exec: $cname $*" >&2
        exit 1
        ;;
    esac
    ;;
  *)
    echo "unexpected docker cmd: $cmd $*" >&2
    exit 1
    ;;
esac
""",
    )


def test_prod00_stream_export_success_and_zero_row_regression(tmp_path: Path) -> None:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    _make_fake_age(bin_dir)

    docker_log = tmp_path / "docker.log"
    rows_file = tmp_path / "rows.txt"
    rows_file.write_text("items:12\nusers:3\n", encoding="utf-8")
    _make_fake_prod_docker(bin_dir, docker_log, rows_file)

    env_file = tmp_path / "export.env"
    env_file.write_text(f"BACKUP_AGE_PUBKEY={FAKE_PUBKEY}\n", encoding="utf-8")
    state_file = tmp_path / "state.json"

    res = subprocess.run(
        [str(PROD_SCRIPT)],
        env=_base_env(bin_dir, env_file, state_file, SSH_ORIGINAL_COMMAND="export"),
        capture_output=True,
    )
    assert res.returncode == 0, res.stderr.decode("utf-8", errors="replace")
    docker_calls = docker_log.read_text(encoding="utf-8")
    assert "--memory=512m" in docker_calls
    assert "rm -fv infra3-export-pg-verify-" in docker_calls
    assert "rm -f infra3-export-pg-verify-" not in docker_calls

    entries = _decode_fake_age_tar(res.stdout, FAKE_PUBKEY)
    manifest = json.loads(entries["manifest.json"].decode("utf-8"))
    assert manifest["host"] == "prod00"
    assert manifest["rebuildable_excluded"] == []
    assert manifest["databases"]["todo-postgres"]["total_rows"] == 15
    assert manifest["databases"]["todo-postgres"]["sha256"]
    assert manifest["redis"]["todo-redis"]["bytes"] > 0
    assert b"CREATE TABLE items" in entries["postgres/todo-postgres/postgres.sql"]
    assert entries["postgres/todo-postgres/postgres_counts.txt"] == b"items:12\nusers:3\n"
    assert entries["redis/todo-redis/dump.rdb"] == b"REDIS0011fake-rdb-bytes"

    state = json.loads(state_file.read_text(encoding="utf-8"))
    assert state["databases"]["todo-postgres"]["total_rows"] == 15

    # Now simulate regression from 15 rows to 0 rows; must fail closed with 0 stdout bytes.
    rows_file.write_text("items:0\nusers:0\n", encoding="utf-8")
    res_reg = subprocess.run(
        [str(PROD_SCRIPT)],
        env=_base_env(bin_dir, env_file, state_file),
        capture_output=True,
    )
    assert res_reg.returncode == 1
    assert res_reg.stdout == b""
    assert json.loads(state_file.read_text(encoding="utf-8"))["databases"]["todo-postgres"][
        "total_rows"
    ] == 15


def test_prod00_stream_export_fails_when_zero_stores_discovered(tmp_path: Path) -> None:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    _make_fake_age(bin_dir)
    _write_exec(
        bin_dir / "docker",
        "#!/usr/bin/env bash\nexit 0\n",
    )
    env_file = tmp_path / "export.env"
    env_file.write_text(f"BACKUP_AGE_PUBKEY={FAKE_PUBKEY}\n", encoding="utf-8")

    res = subprocess.run(
        [str(PROD_SCRIPT)],
        env=_base_env(bin_dir, env_file, tmp_path / "state.json"),
        capture_output=True,
    )
    assert res.returncode == 1
    assert res.stdout == b""


def _setup_data00_stubs(
    tmp_path: Path,
    *,
    mounted: bool,
    containers: list[str],
    buckets: dict[str, dict[str, bytes]],
) -> tuple[Path, Path, Path]:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir(exist_ok=True)
    _make_fake_age(bin_dir)

    _write_exec(
        bin_dir / "mountpoint",
        f"#!/usr/bin/env bash\nexit {0 if mounted else 1}\n",
    )
    container_lines = "\\n".join(containers)
    _write_exec(
        bin_dir / "docker",
        f"""#!/usr/bin/env bash
set -euo pipefail
if [ "${{1:-}}" = "ps" ]; then
  printf '{container_lines}\\n'
  exit 0
fi
exit 1
""",
    )

    mock_s3 = tmp_path / "mock_s3"
    mock_s3.mkdir(exist_ok=True)
    for bname, files in buckets.items():
        bdir = mock_s3 / bname
        bdir.mkdir(parents=True, exist_ok=True)
        for rel, content in files.items():
            fpath = bdir / rel
            fpath.parent.mkdir(parents=True, exist_ok=True)
            fpath.write_bytes(content)

    _write_exec(
        bin_dir / "rclone",
        f"""#!/usr/bin/env bash
set -euo pipefail
sub="${{1:-}}"
shift || true
case "$sub" in
  lsd)
    for d in "{mock_s3}"/*; do
      [ -d "$d" ] || continue
      printf '          -1 2026-12-30 00:00:00        -1 %s\\n' "$(basename "$d")"
    done
    ;;
  lsjson)
    bucket="${{@: -1}}"
    bucket="${{bucket#S3:}}"
    python3 -c '
import json, pathlib, sys
root = pathlib.Path(sys.argv[1])
out = []
if root.is_dir():
    for p in sorted(root.rglob("*")):
        if p.is_file():
            out.append({{
                "Path": p.relative_to(root).as_posix(),
                "Size": p.stat().st_size,
                "Hashes": {{"md5": "0" * 32}},
            }})
print(json.dumps(out))
' "{mock_s3}/${{bucket}}"
    ;;
  copy)
    dest="${{@: -1}}"
    src="${{@: -2:1}}"
    bucket="${{src#S3:}}"
    mkdir -p "$dest"
    if [ -d "{mock_s3}/${{bucket}}" ]; then
      cp -a "{mock_s3}/${{bucket}}/." "$dest/" 2>/dev/null || true
    fi
    ;;
  *)
    echo "unexpected rclone subcommand: $sub" >&2
    exit 1
    ;;
esac
""",
    )

    env_file = tmp_path / "export.env"
    env_file.write_text(
        "\n".join(
            [
                f"BACKUP_AGE_PUBKEY={FAKE_PUBKEY}",
                "EXPORT_S3_ENDPOINT=http://127.0.0.1:9000",
                "RUSTFS_EXPORT_READONLY_AK=test-ro-ak",
                "RUSTFS_EXPORT_READONLY_SK=test-ro-sk",
                f"EXPORT_RUSTFS_MOUNT={tmp_path}",
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    state_file = tmp_path / "state.json"
    return bin_dir, env_file, state_file


def test_data00_stream_export_success_and_op_postgres_excluded(tmp_path: Path) -> None:
    bin_dir, env_file, state_file = _setup_data00_stubs(
        tmp_path,
        mounted=True,
        containers=[
            "op-postgres",
            "op-ch",
            "op-redis",
            "signoz-clickhouse",
            "analytics-vault-agent",
        ],
        buckets={"media": {"docs/hello.txt": b"hello-world"}},
    )
    res = subprocess.run(
        [str(DATA_SCRIPT)],
        env=_base_env(bin_dir, env_file, state_file, SSH_ORIGINAL_COMMAND="export"),
        capture_output=True,
    )
    assert res.returncode == 0, res.stderr.decode("utf-8", errors="replace")

    entries = _decode_fake_age_tar(res.stdout, FAKE_PUBKEY)
    manifest = json.loads(entries["manifest.json"].decode("utf-8"))
    assert manifest["host"] == "data00"
    assert manifest["object_counts"] == {"media": 1}
    assert entries["buckets/media/docs/hello.txt"] == b"hello-world"

    excluded = {item["container"]: item["reason"] for item in manifest["rebuildable_excluded"]}
    assert "op-postgres" in excluded
    assert "#363" in excluded["op-postgres"]
    assert "op-ch" in excluded
    assert "op-redis" in excluded
    assert "signoz-clickhouse" in excluded


def test_data00_stream_export_fails_closed_on_unlisted_container(tmp_path: Path) -> None:
    bin_dir, env_file, state_file = _setup_data00_stubs(
        tmp_path,
        mounted=True,
        containers=["op-postgres", "mystery-postgres"],
        buckets={"media": {"a.txt": b"data"}},
    )
    res = subprocess.run(
        [str(DATA_SCRIPT)],
        env=_base_env(bin_dir, env_file, state_file),
        capture_output=True,
    )
    assert res.returncode == 1
    assert res.stdout == b""
    assert b"mystery-postgres" in res.stderr


def test_data00_stream_export_fails_closed_on_bucket_drop_or_missing_bucket(tmp_path: Path) -> None:
    state_file = tmp_path / "state.json"
    state_file.write_text(
        json.dumps({"buckets": {"media": {"object_count": 2}}}),
        encoding="utf-8",
    )

    bin_dir, env_file, state_file = _setup_data00_stubs(
        tmp_path,
        mounted=True,
        containers=["op-postgres"],
        buckets={"media": {}},
    )
    res_empty = subprocess.run(
        [str(DATA_SCRIPT)],
        env=_base_env(bin_dir, env_file, state_file),
        capture_output=True,
    )
    assert res_empty.returncode == 1
    assert res_empty.stdout == b""

    missing_tmp = tmp_path / "missing-bucket-case"
    missing_tmp.mkdir()
    m_state = missing_tmp / "state.json"
    m_state.write_text(
        json.dumps({"buckets": {"media": {"object_count": 2}}}),
        encoding="utf-8",
    )
    m_bin, m_env, m_state = _setup_data00_stubs(
        missing_tmp,
        mounted=True,
        containers=["op-postgres"],
        buckets={},
    )
    res_missing = subprocess.run(
        [str(DATA_SCRIPT)],
        env=_base_env(m_bin, m_env, m_state),
        capture_output=True,
    )
    assert res_missing.returncode == 1
    assert res_missing.stdout == b""


def test_data00_stream_export_fails_closed_when_unmounted(tmp_path: Path) -> None:
    bin_dir, env_file, state_file = _setup_data00_stubs(
        tmp_path,
        mounted=False,
        containers=["op-postgres"],
        buckets={"media": {"a.txt": b"data"}},
    )
    res = subprocess.run(
        [str(DATA_SCRIPT)],
        env=_base_env(bin_dir, env_file, state_file),
        capture_output=True,
    )
    assert res.returncode == 1
    assert res.stdout == b""


def test_data00_rustfs_readonly_bootstrap_fails_closed_and_is_idempotent(tmp_path: Path) -> None:
    docs = yaml.safe_load(DATA_PLAYBOOK.read_text(encoding="utf-8"))
    task_name = "Bootstrap read-only RustFS export user when seeded in /etc/infra3/export.env"
    [task] = [t for t in docs[0]["tasks"] if t.get("name") == task_name]
    shell_body = task["ansible.builtin.shell"].replace(
        '"/etc/infra3/export.env"', '"$TEST_ENV_FILE"'
    )
    assert "mc alias" not in shell_body
    assert "CHANGED" in task["changed_when"]

    env_file = tmp_path / "export.env"
    env_file.write_text(
        "\n".join(
            [
                "RUSTFS_EXPORT_BOOTSTRAP=1",
                "RUSTFS_ADMIN_AK=adminak",
                "RUSTFS_ADMIN_SK=adminsk",
                "RUSTFS_EXPORT_READONLY_AK=roak",
                "RUSTFS_EXPORT_READONLY_SK=rosk",
                "EXPORT_S3_ENDPOINT=http://127.0.0.1:9000",
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    # 1. Missing rc and container must fail closed (never exit 0 silently).
    no_rc = subprocess.run(
        ["bash", "-c", shell_body],
        env={"PATH": "/usr/bin:/bin", "TEST_ENV_FILE": str(env_file)},
        capture_output=True,
        text=True,
    )
    assert no_rc.returncode != 0 and "rc client not found" in no_rc.stderr

    # 2. Missing readonly credential must fail closed.
    bad_env = tmp_path / "bad.env"
    bad_env.write_text("RUSTFS_EXPORT_BOOTSTRAP=1\nRUSTFS_ADMIN_AK=a\n", encoding="utf-8")
    no_cred = subprocess.run(
        ["bash", "-c", shell_body],
        env={"PATH": "/usr/bin:/bin", "TEST_ENV_FILE": str(bad_env)},
        capture_output=True,
        text=True,
    )
    assert no_cred.returncode != 0 and "requires admin and readonly credentials" in no_cred.stderr

    # 3. Working rc creates policy/user/attach on first run (CHANGED) and is a no-op on second.
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    state_p = tmp_path / "rc_state.json"
    state_p.write_text(json.dumps({"policy": False, "user": False, "attached": False}), "utf-8")
    _write_exec(
        bin_dir / "rc",
        f"""#!/usr/bin/env python3
import json, pathlib, sys
sp = pathlib.Path({str(state_p)!r})
st = json.loads(sp.read_text("utf-8"))
a = sys.argv[1:]
if a[:4] == ["admin", "policy", "info", "--json"]:
    sys.exit(0 if st["policy"] else 1)
if a[:3] == ["admin", "policy", "create"]:
    st["policy"] = True; sp.write_text(json.dumps(st), "utf-8"); sys.exit(0)
if a[:4] == ["admin", "user", "info", "--json"]:
    if not st["user"]:
        sys.exit(1)
    pols = ["infra3-export-readonly"] if st["attached"] else []
    print(json.dumps({{"accessKey": a[5], "policies": pols}})); sys.exit(0)
if a[:3] == ["admin", "user", "add"]:
    st["user"] = True; sp.write_text(json.dumps(st), "utf-8"); sys.exit(0)
if a[:3] == ["admin", "policy", "attach"]:
    st["attached"] = True; sp.write_text(json.dumps(st), "utf-8"); sys.exit(0)
sys.exit(f"unexpected rc args: {{a}}")
""",
    )
    run_env = {"PATH": f"{bin_dir}:/usr/bin:/bin", "TEST_ENV_FILE": str(env_file)}
    r1 = subprocess.run(["bash", "-c", shell_body], env=run_env, capture_output=True, text=True)
    assert r1.returncode == 0 and "CHANGED" in r1.stdout, r1.stderr
    r2 = subprocess.run(["bash", "-c", shell_body], env=run_env, capture_output=True, text=True)
    assert r2.returncode == 0 and "CHANGED" not in r2.stdout, r2.stderr
