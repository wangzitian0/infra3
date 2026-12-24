"""Secrets custody, tmpfs runtime mounts, and 1Password quota guard laws."""

from __future__ import annotations

import z3

from lib.formal.registry import register_predicate
from lib.formal.world import OP_MAX_DAILY_CALLS, OP_UNSEAL_MAX_CALLS_PER_HR, SymbolicWorld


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
