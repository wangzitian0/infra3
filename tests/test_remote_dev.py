from __future__ import annotations

import os
import subprocess
from pathlib import Path

from lib.names import FACTS_PATH, load_facts
from lib.remote_dev import build_probe_script, render_ssh_config

ROOT = Path(__file__).resolve().parents[1]


def test_ssh_config_disables_agent_forwarding() -> None:
    facts = load_facts(FACTS_PATH)
    cfg = render_ssh_config(facts, user="zitian")
    assert "Host ubuntu102" in cfg
    assert "HostName 10.73.1.102" in cfg
    assert "ForwardAgent no" in cfg

    override = render_ssh_config(facts, host="192.168.1.150", user="dev", port=2222)
    assert "HostName 192.168.1.150" in override
    assert "User dev" in override
    assert "Port 2222" in override


def test_probe_script_checks_isolation() -> None:
    facts = load_facts(FACTS_PATH)
    script = build_probe_script(facts)
    assert "10.73.1.40" in script
    assert "10.73.1.30" in script
    assert "9000" in script


def test_bootstrap_stops_without_token(tmp_path: Path) -> None:
    env = dict(os.environ)
    env["HOME"] = str(tmp_path)
    env["INFRA3_WS_ROOT"] = str(tmp_path / "zitian")
    res = subprocess.run(
        ["bash", str(ROOT / "scripts" / "bootstrap_remote_dev.sh")],
        env=env,
        capture_output=True,
        text=True,
        check=True,
    )
    assert "NEXT: this host has no 1Password service account token" in res.stdout
    assert "Never copy the agent-vault token" in res.stdout
    assert "Pipe" not in res.stdout
    assert (tmp_path / "zitian" / ".ws" / "secrets").is_dir()
    assert not (tmp_path / "dev_env").exists()


def test_bootstrap_dry_run_orders_ws_apply_before_apps(tmp_path: Path) -> None:
    env = dict(os.environ)
    env["HOME"] = str(tmp_path)
    env["INFRA3_WS_ROOT"] = str(tmp_path / "zitian")
    res = subprocess.run(
        ["bash", str(ROOT / "scripts" / "bootstrap_remote_dev.sh"), "--dry-run", "--with-apps"],
        env=env,
        capture_output=True,
        text=True,
        check=True,
    )
    out = res.stdout
    assert out.count("GIT_ASKPASS=<ephemeral-op-askpass> git clone") == 2
    assert "DEV_ENV_RELEASE=" in out
    assert out.index("ws-apply") < out.index("dev_env_dev")
