from __future__ import annotations

import os
import subprocess
from pathlib import Path

from lib.remote_dev import build_probe_script, render_ssh_config
from lib.ssot import FACTS_PATH, load_facts

ROOT = Path(__file__).resolve().parents[1]
BOOTSTRAP_SCRIPT = ROOT / "scripts" / "bootstrap_bot_os.sh"


def _write_fake_op(bin_dir: Path, payload: str) -> None:
    bin_dir.mkdir(parents=True, exist_ok=True)
    fake_op = bin_dir / "op"
    fake_op.write_text(
        f"#!/bin/bash\nprintf '%s\\n' '{payload}'\n",
        encoding="utf-8",
    )
    fake_op.chmod(0o755)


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


def test_probe_script_checks_all_four_r011_forbidden_endpoints() -> None:
    facts = load_facts(FACTS_PATH)
    script = build_probe_script(facts)
    assert '("10.73.1.40", 22, "prod00_ssh")' in script
    assert '("10.73.1.30", 9000, "data00_prod_s3")' in script
    assert '("10.73.1.20", 8200, "dokploy00_openbao")' in script
    assert '("10.73.1.20", 3000, "dokploy00_dokploy")' in script


def test_bootstrap_bot_os_stops_cleanly_without_token(tmp_path: Path) -> None:
    env = dict(os.environ)
    env["HOME"] = str(tmp_path)
    env.pop("OP_VAULT_BOT_NAME", None)
    res = subprocess.run(
        ["bash", str(BOOTSTRAP_SCRIPT)],
        env=env,
        capture_output=True,
        text=True,
        check=True,
    )
    assert "NEXT: this bot_os sandbox has no 1Password service account token yet" in res.stdout
    assert "Never copy the agent-vault token to ubuntu102" in res.stdout
    assert (tmp_path / ".config" / "bot_os").is_dir()
    containers_conf = tmp_path / ".config" / "containers" / "containers.conf"
    assert containers_conf.is_file()
    assert 'cgroup_manager = "systemd"' in containers_conf.read_text(encoding="utf-8")


def test_bootstrap_bot_os_dry_run_has_no_privileged_workspace_refs(tmp_path: Path) -> None:
    env = dict(os.environ)
    env["HOME"] = str(tmp_path)
    res = subprocess.run(
        ["bash", str(BOOTSTRAP_SCRIPT), "--dry-run"],
        env=env,
        capture_output=True,
        text=True,
        check=True,
    )
    assert "dry-run" in res.stdout
    assert "dev_env" not in res.stdout


def test_bootstrap_bot_os_deletes_token_on_vault_scope_violation(tmp_path: Path) -> None:
    cfg = tmp_path / ".config" / "bot_os"
    cfg.mkdir(parents=True)
    token = cfg / "op-service-account.token"
    bin_dir = tmp_path / "fakebin"

    env = dict(os.environ)
    env["HOME"] = str(tmp_path)
    env["PATH"] = f"{bin_dir}:{env['PATH']}"
    env.pop("OP_VAULT_BOT_NAME", None)

    for payload in (
        '[{"name":"bot-vault"},{"name":"other-vault"}]',
        '[{"name":"wrong-vault"}]',
    ):
        token.write_text("dummy-token-value\n", encoding="utf-8")
        _write_fake_op(bin_dir, payload)
        res = subprocess.run(
            ["bash", str(BOOTSTRAP_SCRIPT), "--expected-vault", "bot-vault", "--skip-clone"],
            env=env,
            capture_output=True,
            text=True,
        )
        assert res.returncode == 1
        assert "SECURITY_ERROR: token scope violation" in res.stderr
        assert not token.exists()


def test_bootstrap_bot_os_accepts_single_matching_vault_via_bot_env(tmp_path: Path) -> None:
    cfg = tmp_path / ".config" / "bot_os"
    cfg.mkdir(parents=True)
    token = cfg / "op-service-account.token"
    token.write_text("dummy-token-value\n", encoding="utf-8")
    (cfg / "bot.env").write_text("OP_VAULT_BOT_NAME=bot-vault\n", encoding="utf-8")

    bin_dir = tmp_path / "fakebin"
    _write_fake_op(bin_dir, '[{"name":"bot-vault"}]')
    (bin_dir / "podman").write_text("#!/bin/sh\n", encoding="utf-8")
    (bin_dir / "podman").chmod(0o755)

    env = dict(os.environ)
    env["HOME"] = str(tmp_path)
    env["PATH"] = f"{bin_dir}:{env['PATH']}"
    env.pop("OP_VAULT_BOT_NAME", None)

    res = subprocess.run(
        ["bash", str(BOOTSTRAP_SCRIPT), "--skip-clone"],
        env=env,
        capture_output=True,
        text=True,
        check=True,
    )
    assert "vault_scope=ok" in res.stdout
    assert "bootstrap_bot_os=complete" in res.stdout
    assert token.exists()


def test_bootstrap_bot_os_keeps_token_and_aborts_on_op_failure(tmp_path: Path) -> None:
    cfg = tmp_path / ".config" / "bot_os"
    cfg.mkdir(parents=True)
    token = cfg / "op-service-account.token"
    token.write_text("dummy-token-value\n", encoding="utf-8")

    bin_dir = tmp_path / "fakebin"
    bin_dir.mkdir(parents=True)
    fake_op = bin_dir / "op"
    fake_op.write_text(
        '#!/bin/bash\necho "simulated network timeout" >&2\nexit 1\n',
        encoding="utf-8",
    )
    fake_op.chmod(0o755)

    bare_repo = tmp_path / "dummy.git"
    subprocess.run(["git", "init", "--bare", str(bare_repo)], check=True, capture_output=True)

    env = dict(os.environ)
    env["HOME"] = str(tmp_path)
    env["PATH"] = f"{bin_dir}:{env['PATH']}"
    env["INFRA3_REPO_URL"] = str(bare_repo)
    env.pop("OP_VAULT_BOT_NAME", None)

    res = subprocess.run(
        ["bash", str(BOOTSTRAP_SCRIPT), "--expected-vault", "bot-vault"],
        env=env,
        capture_output=True,
        text=True,
    )
    assert res.returncode == 1
    assert "keeping token file" in res.stderr
    assert token.exists()
    assert "bootstrap_bot_os=complete" not in res.stdout
    assert not (tmp_path / "bot_workspace" / "infra3").exists()


def test_bootstrap_bot_os_keeps_token_on_unparseable_op_output(tmp_path: Path) -> None:
    cfg = tmp_path / ".config" / "bot_os"
    cfg.mkdir(parents=True)
    token = cfg / "op-service-account.token"
    token.write_text("dummy-token-value\n", encoding="utf-8")

    bin_dir = tmp_path / "fakebin"
    _write_fake_op(bin_dir, "not-json")

    env = dict(os.environ)
    env["HOME"] = str(tmp_path)
    env["PATH"] = f"{bin_dir}:{env['PATH']}"
    env.pop("OP_VAULT_BOT_NAME", None)

    res = subprocess.run(
        ["bash", str(BOOTSTRAP_SCRIPT), "--expected-vault", "bot-vault", "--skip-clone"],
        env=env,
        capture_output=True,
        text=True,
    )
    assert res.returncode == 1
    assert "unparseable 1Password vault list output" in res.stderr
    assert token.exists()
