"""Stage 1 artifact extractors over Git, OpenTofu HCL/JSON, Compose, Ansible, and scripts."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from lib.formal.parsers import (
    extract_hcl_disks,
    extract_hcl_providers,
    extract_hcl_resources,
    extract_hcl_vm_resources,
    extract_rustfs_image_tags,
    extract_tofu_plan_vms,
    hcl_unquote,
    iter_shell_commands,
    load_hcl_file,
    parse_mem_bytes,
    shell_installs_tailscale,
    strict_yaml_load,
    walk_hcl_tokens,
    yaml_installs_tailscale,
)
from lib.formal.priors import version_in_capability_interval
from lib.ssot import OUT_OF_POOL_HOSTS, REPO_ROOT

SCAN_TEXT_SUFFIXES = frozenset({".yml", ".yaml", ".tf", ".py", ".sh"})
_DB_IMAGE_TOKENS = (
    "postgres",
    "pgvector",
    "timescale",
    "clickhouse",
    "redis",
    "valkey",
    "mysql",
    "mariadb",
)
_HCL_FORBIDDEN_TOKENS = (*sorted(OUT_OF_POOL_HOSTS), "Sys.Modify", "Perm.Modify")
_ACCESS_RESOURCE_TYPES = frozenset(
    {
        "cloudflare_zero_trust_access_application",
        "cloudflare_access_application",
        "cloudflare_zero_trust_access_policy",
        "cloudflare_access_policy",
    }
)
_PVE_VNC_REGEX = "^/api2/json/nodes/[^/]+/(qemu|lxc)/[0-9]+/vncwebsocket$"
_ACCESS_PATH_KEYS = ("path", "domain", "destinations", "self_hosted_domains")
SDK_REQUIRED_ENV_TOKENS = (
    "DATABASE_URL",
    "REDIS_URL",
    "S3_ENDPOINT",
    "OTEL_EXPORTER_OTLP_ENDPOINT",
    "OPENPANEL_API_URL",
    "LLM_API_KEY",
    "PORT",
    "ENVIRONMENT",
    "SERVICE_VERSION",
    "GIT_COMMIT_SHA",
    "IMAGE_DIGEST",
    "CONFIGURATION_SHA256",
    "RELEASE_ID",
    "INFRA_SERVICE_ID",
)
_AUTHENTIK_RE = re.compile(r"authentik", re.IGNORECASE)


def iter_repo_text_files(
    root: Path,
    subdirs: tuple[str, ...],
    *,
    suffixes: frozenset[str] | None = None,
    extra_files: tuple[str, ...] = (),
) -> list[tuple[str, str]]:
    """Return sorted (rel_posix, utf8_text) pairs under subdirs/extra_files, skipping binaries."""
    paths: list[Path] = []
    for sub in subdirs:
        base = root / sub
        if not base.exists():
            continue
        for p in sorted(base.rglob("*")):
            if p.is_file() and (suffixes is None or p.suffix.lower() in suffixes):
                paths.append(p)
    for rel_extra in extra_files:
        p = root / rel_extra
        if p.is_file():
            paths.append(p)
    out: list[tuple[str, str]] = []
    for p in paths:
        try:
            text = p.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError):
            continue
        out.append((p.relative_to(root).as_posix(), text))
    return out


def parse_codeowners(path: Path) -> tuple[dict[str, tuple[str, ...]], list[str]]:
    """Return (path->owners mapping, sorted duplicate paths) from CODEOWNERS."""
    if not path.is_file():
        return {}, []
    mapping: dict[str, tuple[str, ...]] = {}
    dups: set[str] = set()
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split()
        key = parts[0]
        if key in mapping:
            dups.add(key)
        mapping[key] = tuple(parts[1:])
    return mapping, sorted(dups)


def _scan_bad_discard(obj: Any) -> bool:
    if isinstance(obj, dict):
        if "discard" in obj and str(hcl_unquote(obj["discard"])).lower() in {
            "ignore",
            "off",
            "false",
        }:
            return True
        return any(_scan_bad_discard(v) for k, v in obj.items() if k != "__comments__")
    return isinstance(obj, list) and any(_scan_bad_discard(x) for x in obj)


def extract_foundation_facts(
    root: Path, *, tofu_plan_json: dict[str, Any] | None = None
) -> dict[str, Any]:
    """Extract host-ref, on_boot, protection/prevent_destroy, and disk discard facts."""
    fdir = root / "stacks" / "00-foundation"
    tf_files = sorted(fdir.rglob("*.tf")) if fdir.is_dir() else []
    if tofu_plan_json is not None:
        vms = extract_tofu_plan_vms(tofu_plan_json)
        bad_discard = [
            f"plan:{lbl}:discard={d.get('discard')!r}"
            for lbl, body in vms
            for d in (body.get("disk") or ())
            if isinstance(d, dict) and str(d.get("discard", "")).lower() not in {"on", "true"}
        ]
        bad_onboot = [
            f"plan:{lbl}:invalid_on_boot" for lbl, body in vms if body.get("on_boot") is not True
        ]
        bad_locks = [
            f"plan:{lbl}:invalid_protection"
            for lbl, body in vms
            if lbl != "disposable" and body.get("protection") is not True
        ]
        return {
            "present": True,
            "bad_refs": [],
            "bad_discard": bad_discard,
            "bad_onboot": bad_onboot if vms else ["no proxmox_virtual_environment_vm resource"],
            "bad_locks": bad_locks if any(lbl != "disposable" for lbl, _ in vms) else [],
        }
    if not tf_files:
        return {
            "present": False,
            "bad_refs": [],
            "bad_discard": [],
            "bad_onboot": [],
            "bad_locks": [],
        }
    bad_refs: list[str] = []
    bad_discard: list[str] = []
    bad_onboot: list[str] = []
    bad_locks: list[str] = []
    found_vm = False
    found_persistent = False
    for tf in tf_files:
        rel = tf.relative_to(root).as_posix()
        try:
            ast = load_hcl_file(tf)
        except ValueError as exc:
            bad_refs.append(f"{rel}:{exc}")
            bad_discard.append(f"{rel}:{exc}")
            bad_onboot.append(f"{tf.name}:{exc}")
            bad_locks.append(f"{tf.name}:{exc}")
            continue
        tok_text = "\n".join(walk_hcl_tokens(ast))
        hits = [t for t in _HCL_FORBIDDEN_TOKENS if re.search(rf"\b{re.escape(t)}\b", tok_text)]
        if hits:
            bad_refs.append(f"{rel}:{hits}")
        vms, dups, perr = extract_hcl_vm_resources(tf)
        if perr or dups:
            msg = f"{rel}:{perr or f'duplicate_vm_labels:{dups}'}"
            bad_discard.append(msg)
            bad_onboot.append(msg)
            bad_locks.append(msg)
            continue
        for lbl, body in vms:
            found_vm = True
            for d in extract_hcl_disks(body):
                disc = str(hcl_unquote(d.get("discard", ""))).lower()
                if disc not in {"on", "true"}:
                    bad_discard.append(f"{rel}:{lbl}:discard={disc!r}")
                    break
            if body.get("on_boot") is not True:
                bad_onboot.append(f"{tf.name}:{lbl}:invalid_on_boot")
            if lbl != "disposable":
                found_persistent = True
                if body.get("protection") is not True:
                    bad_locks.append(f"{tf.name}:{lbl}:invalid_protection")
                lc = body.get("lifecycle") or ()
                pd_vals = [b.get("prevent_destroy") for b in lc if isinstance(b, dict)]
                if not pd_vals or any(v is not True for v in pd_vals):
                    bad_locks.append(f"{tf.name}:{lbl}:invalid_prevent_destroy")
        if _scan_bad_discard(ast):
            bad_discard.append(f"{rel}:discard_off")
    if not found_vm:
        bad_onboot.append("no proxmox_virtual_environment_vm resource found")
    if not found_persistent:
        bad_locks.append("missing persistent proxmox_virtual_environment_vm resource")
    return {
        "present": True,
        "bad_refs": bad_refs,
        "bad_discard": bad_discard,
        "bad_onboot": bad_onboot,
        "bad_locks": bad_locks,
    }


def _audit_access_ast(obj: Any, has_vnc_regex: bool, rel: str, bad: list[str]) -> None:
    if isinstance(obj, dict):
        raw_dec = obj.get("decision")
        dec = str(hcl_unquote(raw_dec)).lower() if isinstance(raw_dec, str) else ""
        if dec == "bypass" and not has_vnc_regex:
            bad.append(f"{rel}:unrestricted_bypass")
        elif dec == "non_identity" and not re.search(
            r"\bservice_token\b", "\n".join(walk_hcl_tokens(obj.get("include")))
        ):
            bad.append(f"{rel}:non_identity_without_service_token")
        for k, v in obj.items():
            if k != "__comments__":
                _audit_access_ast(v, has_vnc_regex, rel, bad)
    elif isinstance(obj, list):
        for item in obj:
            _audit_access_ast(item, has_vnc_regex, rel, bad)


def extract_access_facts(root: Path) -> tuple[int, list[str]]:
    tf_files = sorted((root / "stacks").rglob("*.tf")) if (root / "stacks").is_dir() else []
    bad: list[str] = []
    base_count = 0
    for tf in tf_files:
        rel = tf.relative_to(root).as_posix()
        rows, dups, perr = extract_hcl_resources(tf, _ACCESS_RESOURCE_TYPES)
        if perr or dups:
            bad.append(f"{rel}:{perr or dups}")
            continue
        if not rows:
            continue
        if "10-base/" in rel:
            base_count += len(rows)
        for _rt, _lbl, body in rows:
            has_vnc = _PVE_VNC_REGEX in walk_hcl_tokens(
                [body[k] for k in _ACCESS_PATH_KEYS if k in body]
            )
            _audit_access_ast(body, has_vnc, rel, bad)
    return base_count, bad


def _has_dokploy_ast(tf_path: Path) -> tuple[bool, str | None]:
    providers, req_keys, perr = extract_hcl_providers(tf_path)
    if perr:
        return False, perr
    if any(p.lower() == "dokploy" for p in (*providers, *req_keys)):
        return True, None
    data = load_hcl_file(tf_path)
    for sec in ("resource", "data"):
        for blk in data.get(sec) or ():
            if isinstance(blk, dict) and any(
                str(hcl_unquote(k)).lower().startswith("dokploy_") for k in blk
            ):
                return True, None
    return False, None


def extract_module_stack_facts(root: Path) -> dict[str, Any]:
    mod_dir = root / "modules" / "stack"
    mod_tfs = sorted(mod_dir.rglob("*.tf")) if mod_dir.is_dir() else []
    all_tfs = [
        p
        for d in ("stacks", "modules")
        if (root / d).is_dir()
        for p in sorted((root / d).rglob("*.tf"))
        if p.is_file()
    ]
    leaks: list[str] = []
    for tf in all_tfs:
        rel = tf.relative_to(root).as_posix()
        if rel.startswith("modules/stack/"):
            continue
        found, perr = _has_dokploy_ast(tf)
        if perr or found:
            leaks.append(f"{rel}:{perr}" if perr else rel)
    if not mod_tfs:
        return {
            "present": False,
            "leaks": leaks,
            "mod_ok": False,
            "mod_err": "",
            "sdk_missing": [],
            "sdk_errs": [],
            "cfg_ok": False,
        }
    mod_errs = [p for tf in mod_tfs if (p := _has_dokploy_ast(tf)[1])]
    mod_ok = not mod_errs and any(_has_dokploy_ast(tf)[0] for tf in mod_tfs)
    tokens: list[str] = []
    parse_errs: list[str] = []
    for tf in mod_tfs:
        try:
            tokens.extend(walk_hcl_tokens(load_hcl_file(tf)))
        except ValueError as exc:
            parse_errs.append(str(exc))
    tok_text = "\n".join(tokens)
    missing = [
        t for t in SDK_REQUIRED_ENV_TOKENS if not re.search(rf"\b{re.escape(t)}\b", tok_text)
    ]
    return {
        "present": True,
        "leaks": leaks,
        "mod_ok": mod_ok,
        "mod_err": str(mod_errs or ("missing provider" if not mod_ok else "")),
        "sdk_missing": missing,
        "sdk_errs": parse_errs,
        "cfg_ok": not parse_errs and "configs" in tok_text and "$$" in tok_text,
    }


def extract_compose_db_swap_errors(root: Path) -> tuple[bool, list[str]]:
    sdir = root / "services"
    if not sdir.is_dir():
        return False, []
    files = sorted(list(sdir.rglob("compose.yaml")) + list(sdir.rglob("compose.yml")))
    if not files:
        return False, []
    bad: list[str] = []
    for cf in files:
        errs: list[str] = []
        try:
            data = strict_yaml_load(cf.read_text(encoding="utf-8"), cf.name, errs)
        except Exception as exc:
            bad.append(f"{cf.name}: invalid YAML: {exc}")
            continue
        if errs:
            bad.extend(errs)
            continue
        for svc_name, svc in ((data or {}).get("services") or {}).items():
            if not isinstance(svc, dict):
                continue
            image = str(svc.get("image") or "").lower()
            if any(tok in image for tok in _DB_IMAGE_TOKENS):
                mem = parse_mem_bytes(svc.get("mem_limit"))
                mswap = parse_mem_bytes(svc.get("memswap_limit"))
                if mem is None or mswap is None or mswap != mem:
                    bad.append(f"{cf.name}:{svc_name} missing memswap_limit==mem_limit")
    return True, bad


def extract_rustfs_and_driver_errors(root: Path, priors: dict[str, Any]) -> list[str]:
    caps = priors["component_capabilities"]
    rustfs_cap = caps["rustfs_strict_full_disk_safety"]
    forbidden = [
        str(d).lower() for d in caps["docker_overlay2_cgroupv2_xfs"].get("forbidden_drivers") or ()
    ]
    drv_re = (
        re.compile(
            r'(?:["\']?storage[-_]driver["\']?\s*[:=]\s*|--storage-driver(?:=|\s+))'
            r'["\']?(?:' + "|".join(re.escape(d) for d in forbidden) + r")"
            r'(?=["\']|\s|,|}|$)',
            re.IGNORECASE,
        )
        if forbidden
        else None
    )
    errs: list[str] = []
    for rel, text in iter_repo_text_files(
        root, ("services", "hosts"), suffixes=frozenset({".yml", ".yaml", ".json", ".toml"})
    ):
        cleaned = "\n".join(ln for ln in text.splitlines() if not ln.lstrip().startswith("#"))
        for tag in extract_rustfs_image_tags(cleaned):
            if not version_in_capability_interval(tag, rustfs_cap):
                errs.append(
                    f"{rel}:rustfs_outside_interval({tag},"
                    + f"[{rustfs_cap['min_version']},{rustfs_cap['max_version_exclusive']}))"
                )
        if drv_re is not None and drv_re.search(cleaned):
            errs.append(f"{rel}:forbidden_docker_storage_driver")
    return errs


def extract_ansible_pull_script_errors(root: Path) -> list[str]:
    script = root / "scripts" / "ansible_pull_run.sh"
    if not (root == REPO_ROOT or (root / "scripts").is_dir()):
        return []
    if not script.is_file():
        return ["missing required scripts/ansible_pull_run.sh"]
    raw = script.read_text(encoding="utf-8")
    try:
        cmds = iter_shell_commands(raw)
    except ValueError as exc:
        return [f"ansible_pull_run.sh parse error: {exc}"]
    errs: list[str] = []
    if not any("[0-9a-f]{40}" in " ".join(argv) for argv in cmds) and not any(
        "[0-9a-f]{40}" in ln for ln in raw.splitlines() if not ln.lstrip().startswith("#")
    ):
        errs.append("ansible_pull_run.sh missing active 40-char hex .iac validation")
    if not any(
        argv[0] == "git"
        and "checkout" in argv
        and "--quiet" in argv
        and "$iac_ref" in argv
        and "facts.yaml" in argv
        and "lib/__init__.py" in argv
        and "lib/ssot.py" in argv
        for argv in cmds
    ):
        errs.append(
            "ansible_pull_run.sh must check out facts.yaml, lib/__init__.py, "
            + "and lib/ssot.py from $iac_ref"
        )
    pull_cmds = [argv for argv in cmds if argv[0] == "ansible-pull"]
    if not pull_cmds:
        errs.append("ansible_pull_run.sh missing exec ansible-pull invocation")
    for argv in pull_cmds:
        tokens = set(argv)
        if "--full" not in tokens or "--clean" not in tokens:
            errs.append("exec ansible-pull must pass --full --clean")
        if "-o" in tokens or "--only-if-changed" in tokens:
            errs.append("exec ansible-pull must not pass -o/--only-if-changed")
        if "--verify-commit" in tokens:
            errs.append("exec ansible-pull must not pass --verify-commit")
    return errs


def _walk_yaml_strings(obj: Any) -> list[str]:
    if isinstance(obj, str):
        return [obj]
    if isinstance(obj, list):
        return [s for item in obj for s in _walk_yaml_strings(item)]
    if isinstance(obj, dict):
        return [s for k, v in obj.items() if k != "name" for s in _walk_yaml_strings(v)]
    return []


def extract_dokploy_unseal_fact(root: Path) -> tuple[str, str]:
    pb = root / "hosts" / "dokploy00" / "playbook.yml"
    if not pb.is_file():
        return "PENDING", "hosts/dokploy00/playbook.yml missing for OpenBao unseal check"
    errs: list[str] = []
    try:
        data = strict_yaml_load(pb.read_text(encoding="utf-8"), pb.name, errs)
    except Exception as exc:
        return "FAIL", f"invalid dokploy00 playbook YAML: {exc}"
    if errs:
        return "FAIL", str(errs)
    values_text = "\n".join(_walk_yaml_strings(data)).lower()
    if "openbao" not in values_text:
        return "PENDING", "dokploy00 OpenBao unseal retry unit not yet implemented in playbook"
    if "backoff" not in values_text or "disable backoff" in values_text:
        return "FAIL", "dokploy00 OpenBao unseal must enforce exponential backoff"
    return "PASS", "dokploy00 OpenBao unseal task configures backoff retries"


def extract_non_gw_tailscale_hits(root: Path, gw_names: set[str]) -> list[str]:
    scan_dirs: list[Path] = []
    hosts_root = root / "hosts"
    if hosts_root.is_dir():
        scan_dirs.extend(
            p for p in sorted(hosts_root.iterdir()) if p.is_dir() and p.name not in gw_names
        )
    if (root / "scripts").is_dir():
        scan_dirs.append(root / "scripts")
    hits: list[str] = []
    for base in scan_dirs:
        for p in sorted(base.rglob("*")):
            if not p.is_file():
                continue
            rel = p.relative_to(root).as_posix()
            if p.suffix in {".yml", ".yaml"}:
                hits.extend(f"{rel}->{h}" for h in yaml_installs_tailscale(p))
            elif p.suffix == ".sh":
                try:
                    raw_sh = p.read_text(encoding="utf-8")
                    if shell_installs_tailscale(raw_sh):
                        hits.append(f"{rel}:shell_tailscale_install_or_start")
                except UnicodeDecodeError:
                    continue
                except ValueError:
                    hits.append(f"{rel}:shell_parse_error")
    return hits


def find_authentik_hits(root: Path) -> list[str]:
    return [
        rel
        for rel, text in iter_repo_text_files(
            root,
            ("services", "modules", "stacks", "hosts", "scripts"),
            suffixes=SCAN_TEXT_SUFFIXES,
            extra_files=("facts.yaml",),
        )
        if _AUTHENTIK_RE.search(text)
    ]


def find_substring_hits(
    root: Path,
    subdirs: tuple[str, ...],
    tokens: tuple[str, ...],
    *,
    suffixes: frozenset[str] | None = None,
    extra_files: tuple[str, ...] = (),
    case_insensitive: bool = False,
) -> list[str]:
    hits: list[str] = []
    for rel, text in iter_repo_text_files(
        root, subdirs, suffixes=suffixes, extra_files=extra_files
    ):
        hay = text.lower() if case_insensitive else text
        found = [t for t in tokens if (t.lower() if case_insensitive else t) in hay]
        if found:
            hits.append(f"{rel}:{found}")
    return hits
