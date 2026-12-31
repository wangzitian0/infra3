"""Isolation between machines, as `facts.yaml` and the VM firewall declare it (#496).

Each test reads the real files, then breaks a copy of what it read and expects a finding.
The flow checks read declarations: that the running firewall follows them is not shown here.
"""

from __future__ import annotations

import copy
import ipaddress
from collections.abc import Callable
from typing import Any

from lib.repo_reading.hcl import hcl_unquote, load_hcl_file
from lib.repo_reading.inventory import vps_canary_allowlist
from lib.ssot import (
    FOLLOW_MAIN_TIERS,
    REPO_ROOT,
    load_facts,
    machines_by_tier,
    prod_s3_endpoint,
    shared_endpoint,
)

FACTS = load_facts()
FIREWALL_TF = REPO_ROOT / "stacks" / "00-foundation" / "firewall.tf"
GATEWAY_IPFILTER = "${each.key == local.gateway_name ? false : true}"

Facts = dict[str, Any]
Wanted = Callable[[set[int]], bool]


def _findings(check: Callable[[Facts], list[str]], *breaks: Callable[[Facts], object]) -> None:
    """The real facts pass, and every broken copy of them does not."""
    assert check(FACTS) == []
    for index, break_it in enumerate(breaks):
        facts = copy.deepcopy(FACTS)
        break_it(facts)
        assert facts != FACTS, f"break {index} changed nothing"
        assert check(facts), f"break {index} was not found"


def _flow(src: str, dst: str, *ports: int, **extra: Any) -> Callable[[Facts], None]:
    return lambda f: f["flows"].append({"from": src, "to": dst, "ports": list(ports), **extra})


def _both(*breaks: Callable[[Facts], None]) -> Callable[[Facts], None]:
    return lambda f: [break_it(f) for break_it in breaks]


def _machine(name: str, **values: Any) -> Callable[[Facts], None]:
    return lambda f: f["machines"][name].update(values)


def _tier(facts: Facts, *tiers: str) -> set[str]:
    found = set(machines_by_tier(facts, set(tiers)))
    assert found, f"facts.yaml has no machine of tier {tiers}"
    return found


def _pool(facts: Facts) -> set[str]:
    return {name for name, spec in facts["machines"].items() if not spec.get("external")}


def _edges(facts: Facts) -> tuple[list[tuple[str, str, set[int]]], list[str]]:
    """Enabled flows between machines, and the flows that cannot be read.

    A flow that names an unknown end, or no valid port, is a finding of every graph check: a
    path through it would otherwise be missing from the graph.
    """
    machines = facts["machines"]
    edges: list[tuple[str, str, set[int]]] = []
    errors: list[str] = []
    for index, flow in enumerate(facts["flows"]):
        src, dst, ports = flow.get("from"), flow.get("to"), flow.get("ports")
        ok = isinstance(ports, list) and ports
        ok = ok and all(type(p) is int and 1 <= p <= 65535 for p in ports)
        if not ok or (src not in machines and src != "all_vms"):
            errors.append(f"flow[{index}]: unreadable source or ports")
        elif dst not in machines and dst != "internet":
            errors.append(f"flow[{index}]: unknown destination {dst!r}")
        elif flow.get("enabled", True) and dst != "internet":
            sources = _pool(facts) if src == "all_vms" else {src}
            edges += [(source, dst, set(ports)) for source in sources if source != dst]
    assert edges, "no flow was read"
    return edges, errors


def _ssh_closure(facts: Facts, edges: list, src: str) -> set[str]:
    """The machines that `src` can log in to, directly or through other machines."""
    control = {
        int(facts["machines"][name].get("control_port", 3000))
        for name in _tier(facts, "deploy_ctrl")
    }
    pivots = _tier(facts, "deploy_ctrl", "nonprod_app")
    seen: set[str] = set()
    todo = [src]
    while todo:
        here = todo.pop()
        for a, b, ports in edges:
            if a == here and b not in seen and (22 in ports or (b in pivots and ports & control)):
                seen.add(b)
                todo.append(b)
    return seen - {src}


def _reaches(facts: Facts, sources: set[str], targets: set[str], wanted: Wanted) -> list[str]:
    """Paths of zero or more logins followed by one flow whose ports are `wanted`."""
    edges, errors = _edges(facts)
    found = list(errors)
    for src in sorted(sources):
        logins = _ssh_closure(facts, edges, src)
        hit = {b for a, b, ports in edges if a in logins | {src} and wanted(ports)} | logins
        found += [f"{src} reaches {dst}" for dst in sorted(hit & targets - {src})]
    return found


def _firewall_options() -> dict[str, dict]:
    found = {}
    for block in load_hcl_file(FIREWALL_TF)["resource"]:
        for kind, named in block.items():
            if hcl_unquote(kind) == "proxmox_virtual_environment_firewall_options":
                found |= {hcl_unquote(label): body for label, body in named.items()}
    return found


# --- R-009 ------------------------------------------------------------------------------------


def _home_depends_on_vps(facts: Facts) -> list[str]:
    machines = facts["machines"]
    vps = _tier(facts, "external_vps")
    vps |= {name for name, spec in machines.items() if spec.get("external")}
    edges, found = _edges(facts)
    deployers = _tier(facts, "deploy_ctrl")
    found += [f"{a} needs {b}" for a, b, _ in edges if b in vps and a not in deployers]
    placed = {
        f"{sec}.{k}": v.get("at") for sec in ("envs", "shared") for k, v in facts[sec].items()
    }
    for app, spec in facts["apps"].items():
        if app != "canary_vps":
            placed |= {f"apps.{app}.{env}": at for env, at in (spec.get("at") or {}).items()}
    found += [f"{k} runs off site on {at}" for k, at in placed.items() if at in vps]
    found += [f"{k} runs on an unknown machine" for k, at in placed.items() if at not in machines]
    wireguard = ipaddress.ip_network(facts["networks"]["wireguard"]["cidr"])
    for name in sorted(vps):
        address = machines[name].get("wg_ip")
        if not address or ipaddress.ip_address(address) not in wireguard:
            found.append(f"{name} is outside the tunnel network")
    return found


def test_home_independent_of_vps() -> None:
    _findings(
        _home_depends_on_vps,
        _flow("prod00", "vps00", 443),
        lambda f: f["shared"]["bao"].update(at="vps00"),
        lambda f: f["apps"]["portal"]["at"].update(production="vps00"),
        _machine("vps00", wg_ip="198.51.100.7"),
        lambda f: (
            _machine("vps00", external=False)(f),
            f["shared"]["bao"].update(at="vps00"),
        ),
        lambda f: (
            _machine("data00", external=True)(f),
            f["shared"]["bao"].update(at="data00"),
        ),
        _flow("prod00", "dokploy00", 70000),
    )


def _vps_federation(facts: Facts) -> list[str]:
    edges, found = _edges(facts)
    vps = _tier(facts, "external_vps")
    return found + [f"{a} connects in to {b}" for a, b, _ in edges if a in vps]


def test_vps_federation_disabled() -> None:
    _findings(
        _vps_federation,
        _flow("vps00", "dokploy00", 8200),
        lambda f: [flow.pop("enabled", None) for flow in f["flows"]],
    )


# --- R-011: the home network ------------------------------------------------------------------


def _pool_reaches_home_lan(facts: Facts) -> list[str]:
    # The gateway has a leg in the home network, so a login to it is a way there.
    gateways = _tier(facts, "net_gateway")
    return _reaches(facts, _pool(facts) - gateways, gateways, lambda ports: False)


def test_pool_no_home_lan_multihop() -> None:
    _findings(
        _pool_reaches_home_lan,
        _flow("data00", "gateway00", 22),
        _both(_flow("ubuntu102", "ubuntu100", 22), _flow("ubuntu100", "gateway00", 22)),
        _flow("prod00", "192.168.1.254", 443),
    )


def _non_gateway_without_ipfilter(facts: Facts, options: dict | None = None) -> list[str]:
    found = [
        f"{name} has no IP filter"
        for name in sorted(_pool(facts) - _tier(facts, "net_gateway"))
        if facts["machines"][name].get("ipfilter") is not True
    ]
    options = _firewall_options() if options is None else options
    if not options:
        found.append("no VM firewall options were read")
    found += [
        f"firewall options {label!r} do not filter"
        for label, body in options.items()
        if body.get("ipfilter") is not True and body.get("ipfilter") != GATEWAY_IPFILTER
    ]
    return found


def test_non_gw_ipfilter_enabled() -> None:
    _findings(
        _non_gateway_without_ipfilter,
        _machine("prod00", ipfilter=False),
        lambda f: f["machines"]["ubuntu102"].pop("ipfilter"),
    )
    options = _firewall_options()
    for label in options:
        broken = {**options, label: {**options[label], "ipfilter": False}}
        assert _non_gateway_without_ipfilter(FACTS, broken)
    assert _non_gateway_without_ipfilter(FACTS, {})


def _gateway_inner_filtered(facts: Facts, options: dict | None = None) -> list[str]:
    options = _firewall_options() if options is None else options
    found = [
        f"{name} filters its inner side"
        for name in sorted(_tier(facts, "net_gateway"))
        if facts["machines"][name].get("ipfilter") is not False
        or facts["machines"][name].get("keep") is not False
    ]
    if (options.get("disposable") or {}).get("ipfilter") != GATEWAY_IPFILTER:
        found.append("the firewall no longer leaves the gateway unfiltered")
    return found


def test_gw_inner_ipfilter_false() -> None:
    _findings(
        _gateway_inner_filtered,
        _machine("gateway00", ipfilter=True),
        _machine("gateway00", keep=True),
    )
    assert _gateway_inner_filtered(FACTS, {"disposable": {"ipfilter": True}})


def _gateway_outer_unpinned(facts: Facts, firewall: str | None = None) -> list[str]:
    reserved = facts["networks"]["lan"]["reserved"]
    found = [
        f"{name} has no reserved outer address"
        for name in sorted(_tier(facts, "net_gateway"))
        if not facts["machines"][name].get("lan_ip")
        or facts["machines"][name]["lan_ip"] != reserved.get(name)
    ]
    firewall = FIREWALL_TF.read_text(encoding="utf-8") if firewall is None else firewall
    outer = firewall.partition('firewall_ipset" "gateway_net1"')[2].partition("\nresource ")[0]
    if '"ipfilter-net1"' not in outer or "local.gateway_lan_ip" not in outer:
        found.append("the outer side of the gateway is not filtered to its address")
    return found


def test_gw_outer_ipfilter_true() -> None:
    _findings(
        _gateway_outer_unpinned,
        _machine("gateway00", lan_ip="192.168.1.77"),
        lambda f: f["machines"]["gateway00"].pop("lan_ip"),
    )
    text = FIREWALL_TF.read_text(encoding="utf-8")
    assert _gateway_outer_unpinned(FACTS, text.replace('"ipfilter-net1"', '"other"'))


# --- R-011: paths towards production ------------------------------------------------------------


def _nonprod_to_prod(facts: Facts) -> list[str]:
    nonprod = _tier(facts, *FOLLOW_MAIN_TIERS)
    return _reaches(facts, nonprod, _tier(facts, "prod_app"), lambda ports: True)


def test_nonprod_no_prod_multihop() -> None:
    _findings(
        _nonprod_to_prod,
        _flow("ubuntu100", "prod00", 443),
        _both(_flow("ubuntu102", "ubuntu100", 22), _flow("ubuntu100", "prod00", 443)),
        _flow("ubuntu100", "dokploy00", 22),
        _flow("ubuntu100", "nowhere00", 443),
    )


def _nonprod_to_prod_s3(facts: Facts) -> list[str]:
    host, port = prod_s3_endpoint(facts)
    nonprod = _tier(facts, *FOLLOW_MAIN_TIERS)
    return _reaches(facts, nonprod, {host}, lambda ports: bool(ports & {port, 22}))


def test_nonprod_no_prod_s3_multihop() -> None:
    _findings(
        _nonprod_to_prod_s3,
        _flow("ubuntu100", "data00", 9000),
        _both(_flow("ubuntu102", "ubuntu100", 22), _flow("ubuntu100", "data00", 9000)),
    )


def _bot_to_prod(facts: Facts) -> list[str]:
    bots = _tier(facts, "bot_sandbox")
    return _reaches(facts, bots, _tier(facts, "prod_app"), lambda ports: True)


def test_bot_no_prod_multihop() -> None:
    _findings(
        _bot_to_prod,
        _flow("ubuntu102", "prod00", 443),
        _flow("ubuntu102", "dokploy00", 22),
    )


def _bot_to_prod_s3(facts: Facts) -> list[str]:
    host, port = prod_s3_endpoint(facts)
    bots = _tier(facts, "bot_sandbox")
    return _reaches(facts, bots, {host}, lambda ports: bool(ports & {port, 22}))


def test_bot_no_prod_s3_multihop() -> None:
    _findings(
        _bot_to_prod_s3,
        _flow("ubuntu102", "data00", 9000),
        _both(_flow("ubuntu102", "ubuntu100", 22), _flow("ubuntu100", "data00", 9000)),
    )


def _bot_to_control(facts: Facts) -> list[str]:
    bots = _tier(facts, "bot_sandbox")
    bao, bao_port = shared_endpoint(facts, "bao")
    found = _reaches(facts, bots, {bao}, lambda ports: bool(ports & {bao_port, 22}))
    for name in sorted(_tier(facts, "deploy_ctrl")):
        port = int(facts["machines"][name].get("control_port", 3000))
        found += _reaches(facts, bots, {name}, lambda ports, p=port: bool(ports & {p, 22}))
    return found


def test_bot_no_ctrl_multihop() -> None:
    _findings(
        _bot_to_control,
        _flow("ubuntu102", "dokploy00", 8200),
        _flow("ubuntu102", "dokploy00", 3000),
        _both(_flow("ubuntu102", "ubuntu100", 22), _flow("ubuntu100", "dokploy00", 8200)),
    )


def _nonprod_to_other_data(facts: Facts) -> list[str]:
    allowed: dict[str, set[int]] = {}
    for key in ("otlp", "analytics"):
        host, port = shared_endpoint(facts, key)
        allowed.setdefault(host, set()).add(port)
    nonprod = _tier(facts, *FOLLOW_MAIN_TIERS)
    found = []
    for host in sorted(_tier(facts, "shared_data")):
        telemetry = allowed.get(host, set())
        found += _reaches(facts, nonprod, {host}, lambda ports, t=telemetry: bool(ports - t))
    return found


def test_nonprod_no_non_telemetry_data() -> None:
    _findings(
        _nonprod_to_other_data,
        _flow("ubuntu100", "data00", 5432),
        _flow("ubuntu102", "data00", 4318, 9000),
    )


def _prod_to_nonprod(facts: Facts) -> list[str]:
    sources = _tier(facts, "prod_app", "shared_data")
    return _reaches(facts, sources, _tier(facts, *FOLLOW_MAIN_TIERS), lambda ports: True)


def test_no_reverse_prod_to_nonprod() -> None:
    _findings(
        _prod_to_nonprod,
        _flow("prod00", "ubuntu100", 443),
        _flow("data00", "ubuntu102", 4318),
    )


def _into_bot_sandbox(facts: Facts) -> list[str]:
    edges, found = _edges(facts)
    bots = _tier(facts, "bot_sandbox")
    return found + [f"{a} connects in to {b}" for a, b, _ in edges if b in bots]


def test_no_inbound_to_bot_sandbox() -> None:
    _findings(
        _into_bot_sandbox,
        _flow("dokploy00", "ubuntu102", 22),
        _flow("all_vms", "ubuntu102", 4318),
    )


# --- R-011: the external VPS --------------------------------------------------------------------


def _vps_flow_outside_allowlist(facts: Facts) -> list[str]:
    # Disabled flows count: enabling one must not be the first time that it is judged.
    allowed = vps_canary_allowlist(facts)
    vps = _tier(facts, "external_vps")
    flows = [flow for flow in facts["flows"] if flow["from"] in vps]
    found = [] if flows else ["no flow of the VPS was read"]
    for flow in flows:
        ports = set(flow["ports"])
        if flow.get("phase") != "m3_8_canary" or not ports <= allowed.get(flow["to"], frozenset()):
            found.append(f"{flow['from']} to {flow['to']}:{sorted(ports)}")
    return found


def test_vps_canary_allowlist() -> None:
    _findings(
        _vps_flow_outside_allowlist,
        _flow("vps00", "dokploy00", 22, phase="m3_8_canary", enabled=False),
        _flow("vps00", "prod00", 443, phase="m3_8_canary", enabled=False),
        _flow("vps00", "data00", 9000, enabled=False),
    )


def _migration_not_one_way(facts: Facts) -> list[str]:
    flows = [flow for flow in facts["flows"] if flow.get("phase") == "m3_migration"]
    sources = _tier(facts, "prod_app", "shared_data")
    vps = _tier(facts, "external_vps")
    found = [] if flows else ["no migration flow was read"]
    return found + [
        f"{flow['from']} to {flow['to']}:{flow['ports']}"
        for flow in flows
        if flow["from"] not in sources or flow["to"] not in vps or flow["ports"] != [22]
    ]


def test_m3_migration_ssh_one_way() -> None:
    _findings(
        _migration_not_one_way,
        _flow("vps00", "data00", 22, phase="m3_migration", enabled=False),
        _flow("data00", "vps00", 22, 873, phase="m3_migration", enabled=False),
        lambda f: f.update(flows=[x for x in f["flows"] if x.get("phase") != "m3_migration"]),
    )


# --- R-024 --------------------------------------------------------------------------------------


def _not_one_way_in(facts: Facts) -> list[str]:
    gateways = _tier(facts, "net_gateway")
    found = [] if len(gateways) == 1 else [f"gateways: {sorted(gateways)}"]
    return found + [
        f"{name} has a home network address"
        for name in sorted(_pool(facts) - gateways)
        if facts["machines"][name].get("lan_ip") is not None
    ]


def test_single_control_via_gateway() -> None:
    _findings(
        _not_one_way_in,
        _machine("prod00", lan_ip="192.168.1.88"),
        _machine("dokploy00", tier="net_gateway"),
    )
