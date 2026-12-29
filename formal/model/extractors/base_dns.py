"""Stage 1 extractors for public DNS hygiene and 10-base VM-to-DNS taint closure."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from formal.model.parsers import extract_hcl_resources, hcl_unquote, load_hcl_file, walk_hcl_tokens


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


_SCALAR_MACHINE_REF_RE = re.compile(
    r"local\.(?:facts|names)\.machines(?:\.[A-Za-z0-9_-]+|\[[^\]\n]+\])\.[A-Za-z0-9_-]+"
)
_MACHINE_ITER_RE = re.compile(
    r"\b(?:in|keys\s*\(|values\s*\()\s*local\.(?:facts|names)\.machines\b"
)
_LOCAL_REF_RE = re.compile(r"\blocal\.([A-Za-z_][A-Za-z0-9_-]*)\b")


def _collect_base_locals(base_dir: Path, root: Path, errs: list[str]) -> dict[str, str]:
    locals_map: dict[str, str] = {}
    for tf in sorted(base_dir.glob("*.tf")):
        rel = tf.relative_to(root).as_posix()
        try:
            ast = load_hcl_file(tf)
        except ValueError as exc:
            errs.append(f"{rel}:{exc}")
            continue
        for blk in ast.get("locals") or ():
            if not isinstance(blk, dict):
                continue
            for key, val in blk.items():
                if key.startswith("__"):
                    continue
                if key in locals_map:
                    errs.append(f"{rel}:duplicate_local({key})")
                locals_map[key] = "\n".join(walk_hcl_tokens(val))
    return locals_map


def _check_managed_routes_taint(locals_map: dict[str, str], errs: list[str]) -> None:
    if "managed_routes" not in locals_map:
        errs.append("missing managed_routes local in stacks/10-base/*.tf")
        return
    refs = {k: set(_LOCAL_REF_RE.findall(v)) for k, v in locals_map.items()}
    tainted = {
        k
        for k, toks in locals_map.items()
        if ".machines" in _SCALAR_MACHINE_REF_RE.sub("", toks) or _MACHINE_ITER_RE.search(toks)
    }
    changed = True
    while changed:
        changed = False
        for k, dep_set in refs.items():
            if k not in tainted and (dep_set & tainted):
                tainted.add(k)
                changed = True
    reachable: set[str] = set()
    stack = ["managed_routes"]
    while stack:
        cur = stack.pop()
        if cur in reachable:
            continue
        reachable.add(cur)
        for nxt in refs.get(cur, ()):
            if nxt not in reachable:
                stack.append(nxt)
    bad = sorted(reachable & tainted)
    if bad:
        errs.append(f"stacks/10-base:managed_routes_tainted_by_machines({bad})")


def extract_vm_public_dns_coupling_errors(root: Path) -> list[str]:
    """Verify cloudflare_dns_record resources never derive from facts.yaml machines."""
    base_dir = root / "stacks" / "10-base"
    if not base_dir.is_dir():
        return ["missing stacks/10-base directory"]
    tf_files = sorted((root / "stacks").rglob("*.tf"))
    errs: list[str] = []
    dns_count = 0
    for tf in tf_files:
        rel = tf.relative_to(root).as_posix()
        rows, dups, perr = extract_hcl_resources(tf, frozenset({"cloudflare_dns_record"}))
        if perr or dups:
            errs.append(f"{rel}:{perr or dups}")
            continue
        for _rt, lbl, body in rows:
            dns_count += 1
            if not rel.startswith("stacks/10-base/"):
                errs.append(f"{rel}:{lbl}:cloudflare_dns_record_outside_10_base")
            fe_raw = str(hcl_unquote(body.get("for_each", ""))).strip()
            fe_inner = (
                fe_raw[2:-1].strip()
                if fe_raw.startswith("${") and fe_raw.endswith("}")
                else fe_raw
            )
            if fe_inner != "local.managed_routes" or "machines" in fe_inner:
                errs.append(f"{rel}:{lbl}:unsafe_dns_for_each({fe_raw!r})")
    if dns_count == 0:
        errs.append("no cloudflare_dns_record resource found under stacks/")
    locals_map = _collect_base_locals(base_dir, root, errs)
    _check_managed_routes_taint(locals_map, errs)
    return errs
