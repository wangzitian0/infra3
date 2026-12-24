"""Secrets custody, tmpfs runtime mounts, and 1Password backoff quota guard laws."""

from __future__ import annotations

from typing import Any

import yaml
import z3

from lib.formal.priors import compute_backoff_11th_call_sec
from lib.formal.registry import register_clauses, register_gate_b, register_predicate
from lib.formal.world import ClauseSpec, GateBFinding, RepoCheckContext, SymbolicWorld

register_clauses(
    "R-013",
    (
        ClauseSpec(1, "repo_ast", "V-M2-01"),
        ClauseSpec(2, "live_probe", "V-M2-03"),
        ClauseSpec(3, "repo_ast", "V-M2-03"),
        ClauseSpec(4, "live_probe", "V-M2-03"),
    ),
)
register_clauses(
    "R-014",
    (ClauseSpec(1, "repo_ast", "V-M2-01"),),
)


@register_predicate("r013_secrets_and_op_quota")
def r013_secrets_and_op_quota(w: SymbolicWorld) -> z3.BoolRef:
    return z3.And(
        z3.Not(w.connect_server_deployed),
        z3.Not(w.reusable_ts_auth_key_in_op),
        w.runtime_op_qps == 0,
        w.unseal_waits_for_wan,
        w.unseal_backoff_initial_sec >= 5,
        w.unseal_backoff_multiplier >= 2,
        w.unseal_backoff_cap_sec >= 1200,
        w.unseal_11th_call_elapsed_sec > 3600,
        w.unseal_calls_per_hour <= w.op_host_unseal_max_per_hr,
        w.daily_op_cli_calls <= w.op_system_max_cli_per_day,
        w.daily_op_cli_calls * w.op_cli_http_fanout <= w.op_account_daily_http_limit,
        w.secrets_tmpfs_only,
    )


@register_predicate("r014_no_connect_server")
def r014_no_connect_server(w: SymbolicWorld) -> z3.BoolRef:
    return z3.Not(w.connect_server_deployed)


def _find_connect_refs(ctx: RepoCheckContext) -> list[str]:
    hits: list[str] = []
    for sub in ("hosts", "services", "scripts", "stacks", "modules"):
        base = ctx.root / sub
        if not base.exists():
            continue
        for p in sorted(base.rglob("*")):
            if not p.is_file():
                continue
            try:
                text = p.read_text(encoding="utf-8")
            except UnicodeDecodeError:
                continue
            if "1password/connect" in text.lower():
                hits.append(p.relative_to(ctx.root).as_posix())
    return hits


def _walk_yaml_strings(obj: Any) -> list[str]:
    if isinstance(obj, str):
        return [obj]
    if isinstance(obj, list):
        out: list[str] = []
        for item in obj:
            out.extend(_walk_yaml_strings(item))
        return out
    if isinstance(obj, dict):
        out = []
        for k, v in obj.items():
            if k == "name":
                continue
            out.extend(_walk_yaml_strings(v))
        return out
    return []


def _check_dokploy_playbook(dk_pb: Any) -> GateBFinding:
    if not dk_pb.is_file():
        return GateBFinding(
            "PENDING",
            "hosts/dokploy00/playbook.yml missing for OpenBao unseal check",
            gate="V-M2-03",
        )
    data = yaml.safe_load(dk_pb.read_text(encoding="utf-8"))
    values_text = "\n".join(_walk_yaml_strings(data)).lower()
    if "openbao" not in values_text:
        return GateBFinding(
            "PENDING",
            "dokploy00 OpenBao unseal retry unit not yet implemented in playbook",
            gate="V-M2-03",
        )
    if "backoff" not in values_text or "disable backoff" in values_text:
        return GateBFinding(
            "FAIL",
            "dokploy00 OpenBao unseal must enforce exponential backoff",
            gate="V-M2-03",
        )
    return GateBFinding(
        "PASS",
        "dokploy00 OpenBao unseal task configures backoff retries",
        gate="V-M2-03",
    )


@register_gate_b("R-013")
def check_r013(ctx: RepoCheckContext) -> list[GateBFinding]:
    hits = _find_connect_refs(ctx)
    findings = [
        GateBFinding(
            "PASS" if not hits else "FAIL",
            "zero 1Password Connect Server images in hosts/, services/, scripts/, "
            + "stacks/, or modules/"
            if not hits
            else f"forbidden Connect Server reference: {hits}",
            gate="V-M2-01",
        )
    ]

    op_q = ctx.priors["vendor_and_platform_priors"]["onepassword_individual_quota"]
    init_s = op_q["unseal_backoff_initial_sec"]
    mult = op_q["unseal_backoff_multiplier"]
    cap_s = op_q["unseal_backoff_cap_sec"]
    t11 = compute_backoff_11th_call_sec(init_s, mult, cap_s)
    daily_http = op_q["system_max_cli_calls_per_day"] * op_q["cli_max_http_requests_per_call"]
    param_ok = init_s >= 5 and mult >= 2 and cap_s >= 1200
    quota_ok = param_ok and t11 > 3600 and daily_http <= op_q["daily_account_total"]
    findings.append(
        GateBFinding(
            "PASS" if quota_ok else "FAIL",
            f"backoff init={init_s}s mult={mult} cap={cap_s}s -> t11={t11}s>3600s "
            + f"(<=10/hr) and {daily_http}<={op_q['daily_account_total']} HTTP req/day"
            if quota_ok
            else f"backoff quota breach: init={init_s} mult={mult} cap={cap_s} "
            + f"t11={t11}s daily_http={daily_http}",
            gate="V-M2-01",
        )
    )
    findings.append(_check_dokploy_playbook(ctx.root / "hosts" / "dokploy00" / "playbook.yml"))
    return findings


@register_gate_b("R-014")
def check_r014(ctx: RepoCheckContext) -> list[GateBFinding]:
    hits = _find_connect_refs(ctx)
    return [
        GateBFinding(
            "PASS" if not hits else "FAIL",
            "deprecated Connect Server absent from hosts/, services/, scripts/, "
            + "stacks/, and modules/"
            if not hits
            else f"deprecated Connect Server reference: {hits}",
            gate="V-M2-01",
        )
    ]
