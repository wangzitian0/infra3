"""Secrets custody, tmpfs runtime mounts, and 1Password quota guard laws."""

from __future__ import annotations

import z3

from lib.formal.registry import register_clauses, register_gate_b, register_predicate
from lib.formal.world import (
    OP_MAX_DAILY_CALLS,
    OP_UNSEAL_MAX_CALLS_PER_HR,
    ClauseSpec,
    GateBFinding,
    RepoCheckContext,
    SymbolicWorld,
)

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
        w.runtime_op_qps == 0,
        w.unseal_waits_for_wan,
        w.unseal_exponential_backoff,
        w.unseal_calls_per_hour <= OP_UNSEAL_MAX_CALLS_PER_HR,
        w.daily_op_calls <= OP_MAX_DAILY_CALLS,
        w.secrets_tmpfs_only,
    )


@register_predicate("r014_no_connect_server")
def r014_no_connect_server(w: SymbolicWorld) -> z3.BoolRef:
    return z3.Not(w.connect_server_deployed)


def _find_connect_refs(ctx: RepoCheckContext) -> list[str]:
    hits: list[str] = []
    for sub in ("hosts", "services", "scripts"):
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
            if "1password/connect" in text:
                hits.append(p.relative_to(ctx.root).as_posix())
    return hits


@register_gate_b("R-013")
def check_r013(ctx: RepoCheckContext) -> list[GateBFinding]:
    hits = _find_connect_refs(ctx)
    findings = [
        GateBFinding(
            "PASS" if not hits else "FAIL",
            "zero 1Password Connect Server images in hosts/, services/, or scripts/"
            if not hits
            else f"forbidden Connect Server reference: {hits}",
            gate="V-M2-01",
        )
    ]
    dk_pb = ctx.root / "hosts" / "dokploy00" / "playbook.yml"
    if not dk_pb.is_file():
        findings.append(
            GateBFinding(
                "PENDING",
                "hosts/dokploy00/playbook.yml missing for OpenBao unseal check",
                gate="V-M2-03",
            )
        )
    else:
        text = dk_pb.read_text(encoding="utf-8").lower()
        non_comment = "\n".join(
            line for line in text.splitlines() if not line.lstrip().startswith("#")
        )
        if "openbao" not in non_comment:
            findings.append(
                GateBFinding(
                    "PENDING",
                    "dokploy00 OpenBao unseal retry unit not yet implemented in playbook",
                    gate="V-M2-03",
                )
            )
        elif "backoff" not in non_comment:
            findings.append(
                GateBFinding(
                    "FAIL",
                    "dokploy00 OpenBao unseal must enforce exponential backoff",
                    gate="V-M2-03",
                )
            )
        else:
            findings.append(
                GateBFinding(
                    "PASS",
                    "dokploy00 OpenBao unseal task configures backoff retries",
                    gate="V-M2-03",
                )
            )
    return findings


@register_gate_b("R-014")
def check_r014(ctx: RepoCheckContext) -> list[GateBFinding]:
    hits = _find_connect_refs(ctx)
    return [
        GateBFinding(
            "PASS" if not hits else "FAIL",
            "deprecated Connect Server absent from hosts/, services/, and scripts/"
            if not hits
            else f"deprecated Connect Server reference: {hits}",
            gate="V-M2-01",
        )
    ]
