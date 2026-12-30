"""Regression tests for R-011: pool outbound and gateway00 forward home-LAN DROP rules (#301)."""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pytest
import yaml
from hcl2.api import parses_to_tree
from lark import Token, Tree

from formal.model.parsers import load_hcl_file

ROOT = Path(__file__).resolve().parents[1]
LOCALS_TF = ROOT / "stacks" / "00-foundation" / "locals.tf"
FACTS_YAML = ROOT / "facts.yaml"
GATEWAY_PLAYBOOK = ROOT / "hosts" / "gateway00" / "playbook.yml"

_FORWARD_DROP_RULE = "iifname $INT_IF ip daddr $LAN_NET drop"
_FORWARD_ACCEPT_RULE = "iifname $INT_IF oifname $LAN_IF accept"
_OUTPUT_DROP_RULE = "oifname $LAN_IF ip daddr $LAN_NET drop"
_POLICY_DROP_RE = re.compile(r"(?:^|[;\n])\s*policy\s+drop\s*;")
_TASK_LIST_KEYS = ("pre_tasks", "tasks", "post_tasks", "block", "rescue", "always")


@dataclass(frozen=True)
class _RuleExpr:
    fields: dict[str, Any]
    conditional: bool
    index: int


def _direct_child(node: Tree[Any], data: str) -> Tree[Any] | None:
    return next((c for c in node.children if isinstance(c, Tree) and c.data == data), None)


def _direct_children(node: Tree[Any], data: str) -> list[Tree[Any]]:
    return [c for c in node.children if isinstance(c, Tree) and c.data == data]


def _compact_hcl(node: Any) -> str:
    if isinstance(node, Token):
        return "" if node.type == "NL_OR_COMMENT" else str(node).strip()
    if isinstance(node, Tree):
        if node.data == "new_line_or_comment":
            return ""
        return "".join(_compact_hcl(c) for c in node.children)
    return str(node)


def _eval_hcl_value(node: Tree[Any]) -> Any:
    """Decode an HCL2 expr_term AST node into a scalar or canonical expression string."""
    if node.data == "expr_term" and node.children:
        child = node.children[0]
        if isinstance(child, Tree):
            return _eval_hcl_value(child)
        return str(child).strip()
    if node.data == "literal_value" and node.children and isinstance(node.children[0], Token):
        tok = node.children[0]
        if tok.type == "NULL":
            return None
        if tok.type == "TRUE":
            return True
        if tok.type == "FALSE":
            return False
        return str(tok).strip()
    if node.data == "string":
        parts = _direct_children(node, "string_part")
        has_interp = any(_direct_child(p, "interpolation") is not None for p in parts)
        if not has_interp:
            return "".join(str(c) for p in parts for c in p.children if isinstance(c, Token))
        return _compact_hcl(node)
    return _compact_hcl(node)


def _extract_object_fields(obj: Tree[Any]) -> dict[str, Any]:
    fields: dict[str, Any] = {}
    for elem in _direct_children(obj, "object_elem"):
        key_node = _direct_child(elem, "object_elem_key")
        val_node = _direct_child(elem, "expr_term")
        if key_node is None or val_node is None or not key_node.children:
            continue
        raw_key = key_node.children[0]
        key = (
            _eval_hcl_value(raw_key)
            if isinstance(raw_key, Tree)
            else str(raw_key).strip().strip('"')
        )
        fields[str(key)] = _eval_hcl_value(val_node)
    return fields


def _extract_locals_attrs(tree: Tree[Any]) -> dict[str, Tree[Any]]:
    attrs: dict[str, Tree[Any]] = {}
    root = _direct_child(tree, "body") or tree
    for blk in _direct_children(root, "block"):
        ident = _direct_child(blk, "identifier")
        body = _direct_child(blk, "body")
        if ident is None or body is None or _compact_hcl(ident) != "locals":
            continue
        for attr in _direct_children(body, "attribute"):
            attr_ident = _direct_child(attr, "identifier")
            expr = _direct_child(attr, "expr_term")
            if attr_ident is not None and expr is not None:
                attrs[_compact_hcl(attr_ident)] = expr
    return attrs


def _for_object_parts(expr: Tree[Any]) -> tuple[str, str] | None:
    """Return (source_expr, condition_expr) for a top-level for_object_expr."""
    foe = expr.children[0] if expr.data == "expr_term" and expr.children else expr
    if not isinstance(foe, Tree) or foe.data != "for_object_expr":
        return None
    intro = _direct_child(foe, "for_intro")
    if intro is None:
        return None
    in_idx = next(
        (i for i, c in enumerate(intro.children) if isinstance(c, Token) and c.type == "IN"),
        None,
    )
    if in_idx is None:
        return None
    src_node = next(
        (c for c in intro.children[in_idx + 1 :] if isinstance(c, Tree) and c.data == "expr_term"),
        None,
    )
    cond_node = _direct_child(foe, "for_cond")
    cond_str = ""
    if cond_node is not None:
        cond_children = [
            c
            for c in cond_node.children
            if not (isinstance(c, Token) and c.type == "IF")
        ]
        cond_str = "".join(_compact_hcl(c) for c in cond_children)
    if src_node is None:
        return None
    return _compact_hcl(src_node), cond_str


def _for_object_value(expr: Tree[Any]) -> Tree[Any] | None:
    foe = expr.children[0] if expr.data == "expr_term" and expr.children else expr
    if not isinstance(foe, Tree) or foe.data != "for_object_expr":
        return None
    arrow_idx = next(
        (
            i
            for i, c in enumerate(foe.children)
            if isinstance(c, Token) and c.type == "FOR_OBJECT_ARROW"
        ),
        None,
    )
    if arrow_idx is None:
        return None
    return next(
        (c for c in foe.children[arrow_idx + 1 :] if isinstance(c, Tree) and c.data == "expr_term"),
        None,
    )


def _flatten_rule_list(expr: Tree[Any], errs: list[str]) -> list[_RuleExpr]:
    """Flatten concat(...) arguments and rule tuples into an ordered list of rule expressions."""
    inner = expr.children[0] if expr.data == "expr_term" and expr.children else expr
    if not isinstance(inner, Tree):
        errs.append(f"vm_firewall_rules body must be concat(...) or tuple, got {inner!r}")
        return []

    list_nodes: list[Tree[Any]]
    if inner.data == "function_call":
        fn_ident = _direct_child(inner, "identifier")
        args_node = _direct_child(inner, "arguments")
        if fn_ident is None or _compact_hcl(fn_ident) != "concat" or args_node is None:
            errs.append(f"unsupported vm_firewall_rules function call: {_compact_hcl(inner)}")
            return []
        list_nodes = _direct_children(args_node, "expr_term")
    elif inner.data in {"tuple", "for_tuple_expr"}:
        list_nodes = [expr]
    else:
        errs.append(f"unsupported vm_firewall_rules expression kind: {inner.data}")
        return []

    rules: list[_RuleExpr] = []
    idx = 0
    for arg in list_nodes:
        arg_inner = arg.children[0] if arg.data == "expr_term" and arg.children else arg
        if not isinstance(arg_inner, Tree):
            errs.append(f"unsupported rule list argument: {arg_inner!r}")
            continue
        if arg_inner.data == "tuple":
            for item in _direct_children(arg_inner, "expr_term"):
                obj = item.children[0] if item.children else None
                if not isinstance(obj, Tree) or obj.data != "object":
                    errs.append(f"unsupported firewall rule element: {_compact_hcl(item)}")
                    continue
                rules.append(_RuleExpr(_extract_object_fields(obj), conditional=False, index=idx))
                idx += 1
        elif arg_inner.data == "for_tuple_expr":
            obj_expr = next(
                (c for c in arg_inner.children if isinstance(c, Tree) and c.data == "expr_term"),
                None,
            )
            obj = obj_expr.children[0] if obj_expr is not None and obj_expr.children else None
            if not isinstance(obj, Tree) or obj.data != "object":
                errs.append(f"unsupported for-tuple rule body: {_compact_hcl(arg_inner)}")
                continue
            rules.append(_RuleExpr(_extract_object_fields(obj), conditional=True, index=idx))
            idx += 1
        else:
            errs.append(f"unsupported concat argument kind in vm_firewall_rules: {arg_inner.data}")
    return rules


def _dest_refs_lan_cidr(dest: Any) -> bool:
    if not isinstance(dest, str):
        return False
    compact = dest.replace(" ", "")
    return compact in {
        "local.lan_cidr",
        '"${local.lan_cidr}"',
        "local.facts.networks.lan.cidr",
        '"${local.facts.networks.lan.cidr}"',
    }


def _dest_matches_lan(
    dest: Any,
    lan_network: ipaddress.IPv4Network | ipaddress.IPv6Network,
) -> bool:
    if dest is None or _dest_refs_lan_cidr(dest):
        return True
    if not isinstance(dest, str):
        return False
    try:
        return ipaddress.ip_network(dest, strict=False).overlaps(lan_network)
    except ValueError:
        return "lan_cidr" in dest or "lan_ip" in dest


def _dest_covers_lan(
    dest: Any,
    lan_network: ipaddress.IPv4Network | ipaddress.IPv6Network,
) -> bool:
    if _dest_refs_lan_cidr(dest):
        return True
    if not isinstance(dest, str):
        return False
    try:
        candidate = ipaddress.ip_network(dest, strict=False)
    except ValueError:
        return False
    return (
        candidate.version == lan_network.version
        and candidate.supernet_of(lan_network)
    )


def _strip_lan_cond_ws(text: str) -> str:
    return text.replace(" ", "")


def check_pool_outbound_home_lan_drop(locals_tf: Path, facts_path: Path) -> list[str]:
    """Verify non-gateway pool VMs emit an unconditional outbound home-LAN DROP rule first.

    Parses locals_tf via formal.model.parsers.load_hcl_file and hcl2's Lark AST so commented
    blocks are ignored and concat(...) rule ordering is preserved accurately.
    """
    errs: list[str] = []
    try:
        facts = yaml.safe_load(facts_path.read_text(encoding="utf-8"))
    except Exception as exc:
        return [f"{facts_path.name}: failed to parse YAML: {exc}"]
    if not isinstance(facts, dict):
        return [f"{facts_path.name}: root must be a mapping"]

    machines = facts.get("machines")
    lan_cidr_raw = ((facts.get("networks") or {}).get("lan") or {}).get("cidr")
    if not isinstance(machines, dict) or not machines:
        return [f"{facts_path.name}: missing or empty machines map"]
    if not isinstance(lan_cidr_raw, str):
        return [f"{facts_path.name}: missing networks.lan.cidr"]
    lan_network = ipaddress.ip_network(lan_cidr_raw, strict=False)

    pool_vms = sorted(name for name, m in machines.items() if not m.get("external", False))
    gateway_vms = sorted(name for name in pool_vms if machines[name].get("tier") == "net_gateway")
    non_gateway_pool_vms = sorted(name for name in pool_vms if name not in gateway_vms)
    if not pool_vms or not non_gateway_pool_vms:
        return [f"{facts_path.name}: expected at least one non-gateway pool VM"]

    try:
        parsed_dict = load_hcl_file(locals_tf)
        tree = parses_to_tree(locals_tf.read_text(encoding="utf-8"))
    except Exception as exc:
        return [f"{locals_tf.name}: HCL parse error: {exc}"]
    if not parsed_dict.get("locals"):
        return [f"{locals_tf.name}: missing locals block"]

    attrs = _extract_locals_attrs(tree)
    if _compact_hcl(attrs.get("lan_cidr", "")) != "local.facts.networks.lan.cidr":
        errs.append(
            f"{locals_tf.name}: local.lan_cidr must equal local.facts.networks.lan.cidr"
        )

    pool_parts = _for_object_parts(attrs["pool_machines"]) if "pool_machines" in attrs else None
    if pool_parts is None or pool_parts[0] != "local.facts.machines":
        errs.append(f"{locals_tf.name}: local.pool_machines must iterate local.facts.machines")
    elif _strip_lan_cond_ws(pool_parts[1]) != '!lookup(machine,"external",false)':
        errs.append(
            f"{locals_tf.name}: local.pool_machines has unexpected filter: {pool_parts[1]!r}"
        )

    vm_specs_parts = _for_object_parts(attrs["vm_specs"]) if "vm_specs" in attrs else None
    if vm_specs_parts is None or vm_specs_parts[0] != "local.pool_machines" or vm_specs_parts[1]:
        errs.append(
            f"{locals_tf.name}: local.vm_specs must cover all local.pool_machines without filtering"
        )

    ngw_parts = _for_object_parts(attrs["non_gateway_vms"]) if "non_gateway_vms" in attrs else None
    if ngw_parts is None or ngw_parts[0] != "local.vm_specs":
        errs.append(f"{locals_tf.name}: local.non_gateway_vms must iterate local.vm_specs")
    elif _strip_lan_cond_ws(ngw_parts[1]) != "name!=local.gateway_name":
        errs.append(
            f"{locals_tf.name}: local.non_gateway_vms has unexpected filter: {ngw_parts[1]!r}"
        )

    gw_expr = _compact_hcl(attrs.get("gateway_name", ""))
    if "local.pool_machines" not in gw_expr or 'machine.tier=="net_gateway"' not in gw_expr:
        errs.append(
            f"{locals_tf.name}: local.gateway_name must select net_gateway from local.pool_machines"
        )

    if "vm_firewall_rules" not in attrs:
        errs.append(f"{locals_tf.name}: missing local.vm_firewall_rules")
        return errs

    rules_expr = attrs["vm_firewall_rules"]
    rules_parts = _for_object_parts(rules_expr)
    if rules_parts is None or rules_parts[0] != "local.non_gateway_vms" or rules_parts[1]:
        errs.append(
            f"{locals_tf.name}: local.vm_firewall_rules must iterate local.non_gateway_vms "
            f"unconditionally for pool VMs ({', '.join(non_gateway_pool_vms)})"
        )
        return errs

    rules_body = _for_object_value(rules_expr)
    if rules_body is None:
        errs.append(f"{locals_tf.name}: local.vm_firewall_rules missing value expression")
        return errs

    rules = _flatten_rule_list(rules_body, errs)
    drop_rule = next(
        (
            r
            for r in rules
            if not r.conditional
            and r.fields.get("type") == "out"
            and r.fields.get("action") == "DROP"
            and _dest_covers_lan(r.fields.get("dest"), lan_network)
            and r.fields.get("proto") is None
            and r.fields.get("dport") is None
            and r.fields.get("source") is None
        ),
        None,
    )

    search_limit = drop_rule.index if drop_rule is not None else len(rules)
    for rule in rules[:search_limit]:
        if (
            rule.fields.get("type") == "out"
            and rule.fields.get("action") == "ACCEPT"
            and _dest_matches_lan(rule.fields.get("dest"), lan_network)
        ):
            errs.append(
                f"{locals_tf.name}: outbound ACCEPT rule at index {rule.index} "
                f"(dest={rule.fields.get('dest')!r}) matches home LAN before DROP rule"
            )

    if drop_rule is None:
        errs.append(
            f"{locals_tf.name}: missing unconditional outbound DROP rule for local.lan_cidr "
            f"(proto=null, dport=null) covering pool VMs ({', '.join(non_gateway_pool_vms)})"
        )

    return errs


def _iter_ansible_tasks(obj: Any) -> list[dict[str, Any]]:
    tasks: list[dict[str, Any]] = []
    if isinstance(obj, list):
        for item in obj:
            tasks.extend(_iter_ansible_tasks(item))
    elif isinstance(obj, dict):
        for key in _TASK_LIST_KEYS:
            if key in obj:
                tasks.extend(_iter_ansible_tasks(obj[key]))
        if any(k in obj for k in ("ansible.builtin.copy", "copy")):
            tasks.append(obj)
    return tasks


def _strip_nft_comments(text: str) -> str:
    out_lines: list[str] = []
    for line in text.splitlines():
        in_single = False
        in_double = False
        escaped = False
        cut = len(line)
        for i, ch in enumerate(line):
            if escaped:
                escaped = False
                continue
            if ch == "\\" and (in_single or in_double):
                escaped = True
                continue
            if ch == "'" and not in_double:
                in_single = not in_single
            elif ch == '"' and not in_single:
                in_double = not in_double
            elif ch == "#" and not in_single and not in_double:
                cut = i
                break
        out_lines.append(line[:cut])
    return "\n".join(out_lines)


def _extract_nft_blocks(text: str, header_pattern: str) -> list[str]:
    regex = re.compile(header_pattern)
    bodies: list[str] = []
    pos = 0
    while (match := regex.search(text, pos)) is not None:
        brace_start = match.end() - 1
        depth = 0
        end = -1
        for i in range(brace_start, len(text)):
            if text[i] == "{":
                depth += 1
            elif text[i] == "}":
                depth -= 1
                if depth == 0:
                    end = i
                    break
        if end == -1:
            raise ValueError(f"unterminated nftables block matching {header_pattern!r}")
        bodies.append(text[brace_start + 1 : end])
        pos = end + 1
    return bodies


def _split_nft_statements(chain_body: str) -> list[str]:
    stmts: list[str] = []
    buf: list[str] = []
    depth = 0
    for ch in chain_body:
        if ch == "{":
            depth += 1
            buf.append(ch)
        elif ch == "}":
            depth = max(0, depth - 1)
            buf.append(ch)
        elif ch in {";", "\n"} and depth == 0:
            norm = " ".join("".join(buf).split())
            if norm:
                stmts.append(norm)
            buf = []
        else:
            buf.append(ch)
    norm = " ".join("".join(buf).split())
    if norm:
        stmts.append(norm)
    return stmts


def check_gateway_forward_home_lan_drop(playbook_yml: Path) -> list[str]:
    """Verify gateway00's /etc/nftables.conf enforces home-LAN DROP in forward and output."""
    try:
        doc = yaml.safe_load(playbook_yml.read_text(encoding="utf-8"))
    except Exception as exc:
        return [f"{playbook_yml.name}: failed to parse YAML: {exc}"]

    copy_tasks = []
    for task in _iter_ansible_tasks(doc):
        params = task.get("ansible.builtin.copy") or task.get("copy")
        if isinstance(params, dict) and params.get("dest") == "/etc/nftables.conf":
            copy_tasks.append(params)

    if len(copy_tasks) != 1:
        return [
            f"{playbook_yml.name}: expected exactly 1 /etc/nftables.conf copy task, "
            f"found {len(copy_tasks)}"
        ]

    content = copy_tasks[0].get("content")
    if not isinstance(content, str) or not content.strip():
        return [f"{playbook_yml.name}: /etc/nftables.conf copy task has empty content"]

    uncommented = _strip_nft_comments(content)
    try:
        tables = _extract_nft_blocks(uncommented, r"\btable\s+inet\s+infra3_gw\s*\{")
    except ValueError as exc:
        return [f"{playbook_yml.name}: {exc}"]
    if len(tables) != 1:
        return [
            f"{playbook_yml.name}: expected exactly 1 'table inet infra3_gw' block, "
            f"found {len(tables)}"
        ]

    table_body = tables[0]
    errs: list[str] = []
    try:
        forward_chains = _extract_nft_blocks(table_body, r"\bchain\s+forward\s*\{")
        output_chains = _extract_nft_blocks(table_body, r"\bchain\s+output\s*\{")
    except ValueError as exc:
        return [f"{playbook_yml.name}: {exc}"]

    if len(forward_chains) != 1:
        errs.append(
            f"{playbook_yml.name}: expected exactly 1 'chain forward', found {len(forward_chains)}"
        )
    else:
        fwd_body = forward_chains[0]
        if not _POLICY_DROP_RE.search(fwd_body):
            errs.append(f"{playbook_yml.name}: chain forward must declare 'policy drop;'")
        fwd_stmts = _split_nft_statements(fwd_body)
        drop_idx = next((i for i, s in enumerate(fwd_stmts) if s == _FORWARD_DROP_RULE), None)
        accept_idx = next((i for i, s in enumerate(fwd_stmts) if s == _FORWARD_ACCEPT_RULE), None)
        if drop_idx is None:
            errs.append(f"{playbook_yml.name}: chain forward missing '{_FORWARD_DROP_RULE}'")
        if accept_idx is None:
            errs.append(f"{playbook_yml.name}: chain forward missing '{_FORWARD_ACCEPT_RULE}'")
        if drop_idx is not None and accept_idx is not None and drop_idx >= accept_idx:
            errs.append(
                f"{playbook_yml.name}: '{_FORWARD_DROP_RULE}' must appear before "
                f"'{_FORWARD_ACCEPT_RULE}' in chain forward"
            )

    if len(output_chains) != 1:
        errs.append(
            f"{playbook_yml.name}: expected exactly 1 'chain output', found {len(output_chains)}"
        )
    else:
        out_stmts = _split_nft_statements(output_chains[0])
        if _OUTPUT_DROP_RULE not in out_stmts:
            errs.append(f"{playbook_yml.name}: chain output missing '{_OUTPUT_DROP_RULE}'")

    return errs


def test_live_pool_outbound_home_lan_drop() -> None:
    assert check_pool_outbound_home_lan_drop(LOCALS_TF, FACTS_YAML) == []


def test_live_gateway_forward_home_lan_drop() -> None:
    assert check_gateway_forward_home_lan_drop(GATEWAY_PLAYBOOK) == []


def test_fails_when_pool_home_lan_drop_rule_deleted(tmp_path: Path) -> None:
    src = LOCALS_TF.read_text(encoding="utf-8")
    target = (
        "        {\n"
        '          type    = "out"\n'
        '          action  = "DROP"\n'
        "          proto   = null\n"
        "          source  = null\n"
        "          dest    = local.lan_cidr\n"
        "          dport   = null\n"
        '          comment = "Block home LAN management subnet (R-011)"\n'
        "        },\n"
    )
    assert target in src
    mutated = tmp_path / "locals.tf"
    mutated.write_text(src.replace(target, "", 1), encoding="utf-8")

    errs = check_pool_outbound_home_lan_drop(mutated, FACTS_YAML)
    assert any("missing unconditional outbound DROP rule" in e for e in errs), errs


def test_fails_when_pool_home_lan_drop_flipped_to_accept(tmp_path: Path) -> None:
    src = LOCALS_TF.read_text(encoding="utf-8")
    target = (
        '          type    = "out"\n'
        '          action  = "DROP"\n'
        "          proto   = null\n"
        "          source  = null\n"
        "          dest    = local.lan_cidr\n"
    )
    replacement = target.replace('action  = "DROP"', 'action  = "ACCEPT"', 1)
    assert target in src
    mutated = tmp_path / "locals.tf"
    mutated.write_text(src.replace(target, replacement, 1), encoding="utf-8")

    errs = check_pool_outbound_home_lan_drop(mutated, FACTS_YAML)
    assert any("outbound ACCEPT rule" in e for e in errs), errs
    assert any("missing unconditional outbound DROP rule" in e for e in errs), errs


def test_fails_when_pool_home_lan_drop_preceded_by_accept(tmp_path: Path) -> None:
    src = LOCALS_TF.read_text(encoding="utf-8")
    target = (
        "        {\n"
        '          type    = "out"\n'
        '          action  = "DROP"\n'
        "          proto   = null\n"
        "          source  = null\n"
        "          dest    = local.lan_cidr\n"
    )
    preceding_accept = (
        "        {\n"
        '          type    = "out"\n'
        '          action  = "ACCEPT"\n'
        "          proto   = null\n"
        "          source  = null\n"
        "          dest    = local.lan_cidr\n"
        "          dport   = null\n"
        '          comment = "Preceding accept bypass"\n'
        "        },\n"
    )
    assert target in src
    mutated = tmp_path / "locals.tf"
    mutated.write_text(src.replace(target, preceding_accept + target, 1), encoding="utf-8")

    errs = check_pool_outbound_home_lan_drop(mutated, FACTS_YAML)
    assert any("outbound ACCEPT rule" in e and "before DROP" in e for e in errs), errs


def test_fails_when_gateway_forward_lan_drop_deleted(tmp_path: Path) -> None:
    src = GATEWAY_PLAYBOOK.read_text(encoding="utf-8")
    target = f"              {_FORWARD_DROP_RULE}\n"
    assert target in src
    mutated = tmp_path / "playbook.yml"
    mutated.write_text(src.replace(target, "", 1), encoding="utf-8")

    errs = check_gateway_forward_home_lan_drop(mutated)
    assert any(_FORWARD_DROP_RULE in e for e in errs), errs


@pytest.mark.parametrize(
    "comment_prefix",
    ["# ", "  #"],
)
def test_fails_when_gateway_forward_lan_drop_commented_out(
    tmp_path: Path, comment_prefix: str
) -> None:
    src = GATEWAY_PLAYBOOK.read_text(encoding="utf-8")
    target = f"              {_FORWARD_DROP_RULE}\n"
    assert target in src
    mutated = tmp_path / "playbook.yml"
    mutated.write_text(
        src.replace(target, f"              {comment_prefix}{_FORWARD_DROP_RULE}\n", 1),
        encoding="utf-8",
    )

    errs = check_gateway_forward_home_lan_drop(mutated)
    assert any(_FORWARD_DROP_RULE in e for e in errs), errs


def test_fails_when_gateway_forward_lan_drop_after_accept(tmp_path: Path) -> None:
    src = GATEWAY_PLAYBOOK.read_text(encoding="utf-8")
    target = (
        f"              {_FORWARD_DROP_RULE}\n"
        f"              {_FORWARD_ACCEPT_RULE}\n"
    )
    swapped = (
        f"              {_FORWARD_ACCEPT_RULE}\n"
        f"              {_FORWARD_DROP_RULE}\n"
    )
    assert target in src
    mutated = tmp_path / "playbook.yml"
    mutated.write_text(src.replace(target, swapped, 1), encoding="utf-8")

    errs = check_gateway_forward_home_lan_drop(mutated)
    assert any("must appear before" in e for e in errs), errs


def test_fails_when_gateway_output_lan_drop_deleted(tmp_path: Path) -> None:
    src = GATEWAY_PLAYBOOK.read_text(encoding="utf-8")
    target = f"              {_OUTPUT_DROP_RULE}\n"
    assert target in src
    mutated = tmp_path / "playbook.yml"
    mutated.write_text(src.replace(target, "", 1), encoding="utf-8")

    errs = check_gateway_forward_home_lan_drop(mutated)
    assert any(_OUTPUT_DROP_RULE in e for e in errs), errs
