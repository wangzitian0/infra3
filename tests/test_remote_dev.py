from __future__ import annotations

from lib.names import FACTS_PATH, load_facts
from lib.remote_dev import build_probe_script, render_ssh_config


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
