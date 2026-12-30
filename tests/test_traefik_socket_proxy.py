"""Contract tests for Traefik docker-socket-proxy isolation and cleanup (#299)."""

from __future__ import annotations

import subprocess
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
WORKER_PLAYBOOK = ROOT / "hosts/common/dokploy_worker.yml"
EXPECTED_PROXY_IMAGE = (
    "ghcr.io/tecnativa/docker-socket-proxy:v0.4.1"
    "@sha256:3400c429c5f9e1b21d62130fb93b16e2e772d4fb7695bd52fc2b743800b9fe9e"
)


def _load_tasks() -> list[dict]:
    data = yaml.safe_load(WORKER_PLAYBOOK.read_text(encoding="utf-8"))
    assert isinstance(data, list)
    return data


def _find_task_index(tasks: list[dict], needle: str) -> int:
    matches = [i for i, task in enumerate(tasks) if needle in str(task.get("name") or "")]
    assert len(matches) == 1, f"expected exactly one task matching {needle!r}, got {matches}"
    return matches[0]


def _render_ansible_braces(script: str) -> str:
    return script.replace("{{ '{{' }}", "{{").replace("{{ '}}' }}", "}}")


def test_volume_backups_dir_removed_from_loop_and_marked_absent() -> None:
    tasks = _load_tasks()
    mkdir_idx = _find_task_index(tasks, "Ensure /etc/dokploy working directories exist")
    mkdir_loop = tasks[mkdir_idx]["loop"]
    assert "/etc/dokploy/volume-backups" not in mkdir_loop

    absent_tasks = [
        task
        for task in tasks
        if (task.get("ansible.builtin.file") or {}).get("path") == "/etc/dokploy/volume-backups"
    ]
    assert len(absent_tasks) == 1
    assert absent_tasks[0]["ansible.builtin.file"]["state"] == "absent"


def test_traefik_static_config_uses_socket_proxy_endpoint() -> None:
    tasks = _load_tasks()
    copy_idx = _find_task_index(tasks, "Write worker-safe Traefik static configuration")
    copy_spec = tasks[copy_idx]["ansible.builtin.copy"]
    assert copy_spec["dest"] == "/etc/dokploy/traefik/traefik.yml"
    traefik_cfg = yaml.safe_load(copy_spec["content"])
    assert traefik_cfg["providers"]["docker"]["endpoint"] == "tcp://dokploy-socket-proxy:2375"


def test_socket_proxy_task_is_pinned_readonly_and_isolated() -> None:
    tasks = _load_tasks()
    proxy_idx = _find_task_index(tasks, "dokploy-socket-proxy")
    traefik_idx = _find_task_index(tasks, "Ensure standalone dokploy-traefik container")
    config_idx = _find_task_index(tasks, "Write worker-safe Traefik static configuration")
    # The config names the proxy and force_handlers restarts Traefik after a failed play (#371).
    assert proxy_idx < config_idx < traefik_idx

    script = tasks[proxy_idx]["ansible.builtin.shell"]
    assert f'proxy_img="{EXPECTED_PROXY_IMAGE}"' in script
    assert "--driver bridge --internal" in script
    assert 'sock_net="dokploy-traefik-sock"' in script
    assert '--network "$sock_net"' in script
    assert "dokploy-network" not in script
    assert "--memory 64m" in script
    assert "--memory-swap 64m" in script
    assert "-v /var/run/docker.sock:/var/run/docker.sock:ro" in script
    assert '"$cur_nets" != "$sock_net"' in script

    for flag in (
        "POST=0",
        "EXEC=0",
        "VOLUMES=0",
        "AUTH=0",
        "SECRETS=0",
        "BUILD=0",
        "COMMIT=0",
        "CONFIGS=0",
        "IMAGES=0",
        "NODES=0",
        "PLUGINS=0",
        "SYSTEM=0",
        "CONTAINERS=1",
        "NETWORKS=1",
        "SERVICES=1",
        "TASKS=1",
        "INFO=1",
        "VERSION=1",
        "EVENTS=1",
        "PING=1",
    ):
        assert f"-e {flag}" in script, f"missing env flag -e {flag}"

    rendered = _render_ansible_braces(script)
    subprocess.run(["bash", "-n"], input=rendered, text=True, check=True)


def test_traefik_task_drops_docker_sock_and_joins_both_networks() -> None:
    tasks = _load_tasks()
    traefik_idx = _find_task_index(tasks, "Ensure standalone dokploy-traefik container")
    script = tasks[traefik_idx]["ansible.builtin.shell"]

    assert "/var/run/docker.sock" not in script
    assert "*docker.sock*" in script
    assert "json .Mounts" in script
    assert "docker network connect dokploy-traefik-sock dokploy-traefik" in script
    assert "docker network connect dokploy-network dokploy-traefik" in script
    assert "--network dokploy-network" in script

    rendered = _render_ansible_braces(script)
    subprocess.run(["bash", "-n"], input=rendered, text=True, check=True)


@pytest.mark.parametrize(
    ("ping", "run_exit", "passes"), [("OK", 0, True), ("", 0, False), ("OK", 1, False)]
)
def test_socket_proxy_task_fails_unless_the_proxy_answers(
    tmp_path: Path, ping: str, run_exit: int, passes: bool
) -> None:
    tasks = _load_tasks()
    script = tasks[_find_task_index(tasks, "dokploy-socket-proxy")]["ansible.builtin.shell"]
    fakes = {
        "docker": (
            'case "$1" in network) exit 0;; container) exit 1;; '
            f'run) exit {run_exit};; exec) printf %s "{ping}";; esac'
        ),
        "sleep": "exit 0",
    }
    for name, body in fakes.items():
        (tmp_path / name).write_text(f"#!/bin/sh\n{body}\n", encoding="utf-8")
        (tmp_path / name).chmod(0o755)

    done = subprocess.run(
        ["bash", "-c", _render_ansible_braces(script)],
        env={"PATH": f"{tmp_path}:/usr/bin:/bin"},
        capture_output=True,
        text=True,
        check=False,
    )

    assert (done.returncode == 0) is passes, done.stderr
