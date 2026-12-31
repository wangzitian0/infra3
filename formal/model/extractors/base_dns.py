"""Stage 1 extractors for public DNS hygiene and 10-base VM-to-DNS taint closure."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from formal.model.parsers import hcl_unquote, load_hcl_file, walk_hcl_tokens
from lib.repo_reading.public_dns import extract_vm_public_dns_coupling_errors  # noqa: F401


def extract_public_internal_dns_records(root: Path, internal_domain: str) -> list[str]:
    """Scan stacks/**/*.tf for any public DNS record or public ingress publishing *.in.<domain>."""
    stacks_dir = root / "stacks"
    if not stacks_dir.is_dir():
        return []
    hits: list[str] = []
    markers = (f".{internal_domain.lower()}", ".${local.internal_domain}", ".in.")

    def _walk_public_hostnames(obj: Any, rel: str, in_dns: bool = False) -> None:
        if isinstance(obj, dict):
            for k, v in obj.items():
                if k == "__comments__":
                    continue
                key = str(hcl_unquote(k))
                if (in_dns and key == "name") or key == "hostname":
                    tok_text = " ".join(walk_hcl_tokens(v)).lower()
                    if any(m in tok_text for m in markers):
                        hits.append(f"{rel}:{key}")
                else:
                    _walk_public_hostnames(v, rel, in_dns=in_dns)
        elif isinstance(obj, list):
            for item in obj:
                _walk_public_hostnames(item, rel, in_dns=in_dns)

    for tf in sorted(stacks_dir.rglob("*.tf")):
        rel = tf.relative_to(root).as_posix()
        try:
            ast_data = load_hcl_file(tf)
        except ValueError as exc:
            hits.append(f"{rel}:{exc}")
            continue
        for block in ast_data.get("resource") or ():
            if not isinstance(block, dict):
                continue
            for raw_rt, entries in block.items():
                rt = str(hcl_unquote(raw_rt))
                if rt == "cloudflare_dns_record":
                    _walk_public_hostnames(entries, rel, in_dns=True)
                elif rt == "cloudflare_zero_trust_tunnel_cloudflared_config":
                    _walk_public_hostnames(entries, rel, in_dns=False)
        for loc_blk in ast_data.get("locals") or ():
            _walk_public_hostnames(loc_blk, rel, in_dns=False)
    return hits
