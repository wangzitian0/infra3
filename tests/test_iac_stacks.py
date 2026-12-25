"""Static contract and isolation tests for modules/stack, 10-base, and 15-secrets."""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
from pathlib import Path

import hcl2
import pytest

ROOT = Path(__file__).resolve().parents[1]

_SDK_REQUIRED_ENV_KEYS = (
    "DATABASE_URL",
    "REDIS_URL",
    "S3_ENDPOINT",
    "S3_BUCKET",
    "S3_ACCESS_KEY_ID",
    "S3_SECRET_ACCESS_KEY",
    "S3_REGION",
    "OTEL_EXPORTER_OTLP_ENDPOINT",
    "OTEL_SERVICE_NAME",
    "OPENPANEL_API_URL",
    "OPENPANEL_CLIENT_ID",
    "LLM_API_KEY",
    "LLM_BASE_URL",
    "PORT",
    "ENVIRONMENT",
    "SERVICE_VERSION",
    "GIT_COMMIT_SHA",
    "IMAGE_DIGEST",
    "CONFIGURATION_SHA256",
    "RELEASE_ID",
    "INFRA_SERVICE_ID",
)


def _all_tf_text(rel_dir: str) -> str:
    base = ROOT / rel_dir
    return "\n".join(p.read_text(encoding="utf-8") for p in sorted(base.rglob("*.tf")))


def test_modules_stack_declares_full_sdk_env_and_dollar_escaping() -> None:
    mod_text = _all_tf_text("modules/stack")
    missing = [key for key in _SDK_REQUIRED_ENV_KEYS if key not in mod_text]
    assert missing == [], f"modules/stack missing SDK env keys: {missing}"
    assert 'replace(cfg_body, "$", "$$")' in mod_text
    assert 'certificate_type = "none"' in mod_text


def test_10_base_access_and_hygiene_invariants() -> None:
    base_text = _all_tf_text("stacks/10-base")
    assert 'bucket                      = "infra3-state-prod"' in base_text
    assert 'key                         = "stacks/10-base/terraform.tfstate"' in base_text
    assert 'key                         = "stacks/10-base/nodes/terraform.tfstate"' in base_text
    assert "allow_ci_staging    = false" in base_text
    assert "allow_ci_production = true" in base_text
    assert "dokploy-tcp." in base_text
    assert "dokploy-staging-tcp." in base_text
    assert "tcp://" in base_text
    assert 'decision   = "non_identity"' in base_text
    assert 'decision   = "bypass"' not in base_text
    for forbidden in ("xiaozai00", "cat00", "cat01", "cat02", "ops00"):
        assert forbidden not in base_text
    assert "default     = []" in base_text


def test_15_secrets_state_split_and_cross_env_deny_policies() -> None:
    prod_text = _all_tf_text("stacks/15-secrets/prod")
    nonprod_text = _all_tf_text("stacks/15-secrets/nonprod")
    assert 'bucket                      = "infra3-state-prod"' in prod_text
    assert 'key                         = "stacks/15-secrets/prod/terraform.tfstate"' in prod_text
    assert 'bucket                      = "infra3-state-nonprod"' in nonprod_text
    assert (
        'key                         = "stacks/15-secrets/nonprod/terraform.tfstate"'
        in nonprod_text
    )
    assert 'path "${vault_mount.kv.path}/data/+/staging/*"' in prod_text
    assert 'path "${vault_mount.kv.path}/data/+/production/*"' in prod_text
    assert 'capabilities = ["deny"]' in prod_text


def _extract_resource_map(tf_ast: dict) -> dict[tuple[str, str], dict]:
    out: dict[tuple[str, str], dict] = {}
    for block in tf_ast.get("resource") or ():
        for rtype, entries in block.items():
            if rtype.startswith("__"):
                continue
            for name, body in entries.items():
                if not name.startswith("__"):
                    out[(_unquote_hcl_str(rtype), _unquote_hcl_str(name))] = body
    return out


def _unquote_hcl_str(raw: str) -> str:
    s = raw.strip()
    if len(s) >= 2 and s[0] == '"' and s[-1] == '"':
        return s[1:-1]
    return s


def _strip_heredoc(raw: str) -> str:
    s = _unquote_hcl_str(raw)
    m = re.match(r"^<<-?([A-Za-z_][A-Za-z0-9_]*)\n(.*)\n\s*\1$", s, re.DOTALL)
    if m:
        return m.group(2)
    return s


def _extract_ci_nonprod_policy_rules(prod_res: dict[tuple[str, str], dict]) -> dict[str, set[str]]:
    raw_policy = prod_res[("vault_policy", "ci_nonprod")]["policy"]
    policy_hcl = (
        _strip_heredoc(raw_policy)
        .replace("${vault_mount.kv.path}", "kv")
        .replace("${vault_auth_backend.approle.path}", "approle")
    )
    policy_ast = hcl2.loads(policy_hcl)
    rules: dict[str, set[str]] = {}
    for block in policy_ast.get("path") or ():
        for raw_path, body in block.items():
            if raw_path.startswith("__"):
                continue
            caps = {_unquote_hcl_str(c) for c in (body.get("capabilities") or ())}
            rules[_unquote_hcl_str(raw_path)] = caps
    return rules


def test_15_secrets_ci_nonprod_cannot_write_policies_or_roles() -> None:
    prod_ast = hcl2.loads((ROOT / "stacks/15-secrets/prod/main.tf").read_text(encoding="utf-8"))
    nonprod_ast = hcl2.loads(
        (ROOT / "stacks/15-secrets/nonprod/main.tf").read_text(encoding="utf-8")
    )

    prod_res = _extract_resource_map(prod_ast)
    for required in (
        ("vault_policy", "prod_apps"),
        ("vault_policy", "staging_apps"),
        ("vault_policy", "ci_nonprod"),
        ("vault_approle_auth_backend_role", "prod_apps"),
        ("vault_approle_auth_backend_role", "staging_apps"),
        ("vault_approle_auth_backend_role", "ci_nonprod"),
    ):
        assert required in prod_res, f"missing {required} in stacks/15-secrets/prod/main.tf"

    nonprod_res = _extract_resource_map(nonprod_ast)
    assert not nonprod_res, f"stacks/15-secrets/nonprod must declare zero resources: {nonprod_res}"
    removed = {}
    for block in nonprod_ast.get("removed") or ():
        raw_from = block.get("from", "")
        addr = raw_from[2:-1] if raw_from.startswith("${") and raw_from.endswith("}") else raw_from
        lc = (block.get("lifecycle") or [{}])[0]
        removed[addr] = lc.get("destroy")
    assert removed.get("vault_policy.staging_apps") is False
    assert removed.get("vault_approle_auth_backend_role.staging_apps") is False

    rules = _extract_ci_nonprod_policy_rules(prod_res)

    for required_deny in (
        "sys/policies/*",
        "auth/approle/role/*",
        "kv/data/+/production/*",
        "kv/metadata/+/production/*",
    ):
        assert rules.get(required_deny) == {"deny"}, f"expected deny on {required_deny}"

    mutating = {"create", "update", "delete", "sudo"}
    for path_key, caps in rules.items():
        if path_key.startswith("sys/policies") or (
            path_key.startswith("auth/") and "/role" in path_key
        ):
            assert not (caps & mutating), (
                f"ci_nonprod must not hold {sorted(caps & mutating)} on {path_key}"
            )
        if caps & {"create", "update", "delete"}:
            assert path_key.startswith(("kv/data/+/staging/", "kv/metadata/+/staging/")), (
                f"unexpected write grant for ci_nonprod on {path_key}: {sorted(caps)}"
            )


def test_iac_stacks_tofu_fmt_check() -> None:
    if shutil.which("tofu") is None:
        pytest.skip("tofu CLI not installed in python-only ci.yml job (enforced in iac.yml)")
    res = subprocess.run(
        ["bash", str(ROOT / "scripts" / "run_iac_stack.sh"), "fmt-check"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert res.returncode == 0, f"tofu fmt -check failed:\n{res.stdout}\n{res.stderr}"


def test_dokploy_server_omits_description_due_to_null_return() -> None:
    main_tf = (ROOT / "modules" / "stack" / "main.tf").read_text(encoding="utf-8")
    m = re.search(r'resource\s+"dokploy_server"\s+"remote"\s*\{(.*?)\n\}', main_tf, re.DOTALL)
    assert m is not None
    assert "description" not in m.group(1), "dokploy_server must omit description (returns null)"


def _make_stub_tofu(tmp_path: Path, state_file: Path, log_file: Path) -> Path:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir(exist_ok=True)
    stub = bin_dir / "tofu"
    stub.write_text(
        f"""#!/usr/bin/env python3
import json, os, sys
from pathlib import Path

args = sys.argv[1:]
log_path = Path({str(log_file)!r})
state_path = Path({str(state_file)!r})
with log_path.open("a", encoding="utf-8") as lf:
    lf.write(" ".join(args) + "\\n")

state = json.loads(state_path.read_text(encoding="utf-8"))
rest = [a for a in args if not a.startswith("-chdir=")]
if not rest:
    sys.exit(0)
cmd = rest[0]
if cmd == "init":
    sys.exit(0)
if cmd == "plan":
    out_path = None
    detailed = "-detailed-exitcode" in rest
    for a in rest:
        if a.startswith("-out="):
            out_path = Path(a.split("=", 1)[1])
    if out_path is not None:
        out_path.write_text(json.dumps(state["plan"]), encoding="utf-8")
    if detailed:
        sys.exit(int(state.get("post_plan_rc", 0)))
    sys.exit(0)
if cmd == "show":
    plan_arg = Path(rest[-1])
    print(plan_arg.read_text(encoding="utf-8"))
    sys.exit(0)
if cmd == "apply":
    if "-auto-approve" in rest:
        sys.exit(99)
    sys.exit(int(state.get("apply_rc", 0)))
sys.exit(0)
""",
        encoding="utf-8",
    )
    stub.chmod(0o755)
    return bin_dir


def _run_wrapper(
    bin_dir: Path, action: str, stack: str, extra_env: dict[str, str]
) -> subprocess.CompletedProcess[str]:
    env = dict(os.environ)
    env["PATH"] = f"{bin_dir}:{env['PATH']}"
    env["PLAN_DIGEST_KEY"] = "unit-test-hmac-key"
    env.pop("EXPECTED_PLAN_DIGEST", None)
    env.pop("CONFIRM_DESTROY_TARGETS", None)
    env.update(extra_env)
    return subprocess.run(
        ["bash", str(ROOT / "scripts" / "run_iac_stack.sh"), action, stack],
        env=env,
        capture_output=True,
        text=True,
    )


def _extract_digest(output: str) -> str:
    m = re.search(r"^PLAN_DIGEST: ([0-9a-f]{64})$", output, re.MULTILINE)
    assert m is not None, f"missing PLAN_DIGEST in:\n{output}"
    return m.group(1)


def test_run_iac_stack_binds_apply_to_digest_and_destroy_targets(tmp_path: Path) -> None:
    state_file = tmp_path / "state.json"
    log_file = tmp_path / "tofu.log"
    base_plan = {
        "resource_changes": [
            {
                "address": "vault_policy.example",
                "mode": "managed",
                "type": "vault_policy",
                "name": "example",
                "provider_name": "registry.opentofu.org/hashicorp/vault",
                "change": {
                    "actions": ["create"],
                    "before": None,
                    "after": {"policy": "secret-attribute-never-print"},
                },
            },
            {
                "address": "vault_mount.kv",
                "mode": "managed",
                "type": "vault_mount",
                "name": "kv",
                "provider_name": "registry.opentofu.org/hashicorp/vault",
                "change": {"actions": ["no-op"], "before": {}, "after": {}},
            },
        ]
    }
    state_file.write_text(json.dumps({"plan": base_plan}), encoding="utf-8")
    bin_dir = _make_stub_tofu(tmp_path, state_file, log_file)

    # 1. plan-summary prints counts, names, digest, and omits secret attribute values.
    p = _run_wrapper(bin_dir, "plan-summary", "stacks/15-secrets/prod", {})
    assert p.returncode == 0, p.stderr
    assert "SUMMARY: create=1 update=0 replace=0 delete=0 forget=0 import=0 noop=1" in p.stdout
    assert "  create vault_policy.example" in p.stdout
    assert "DESTROY_OR_REPLACE_TARGETS: none" in p.stdout
    assert "secret-attribute-never-print" not in p.stdout + p.stderr
    digest = _extract_digest(p.stdout)

    # 2. Live state changes between plan-summary and apply -> apply refuses.
    drifted_plan = json.loads(json.dumps(base_plan))
    drifted_plan["resource_changes"][0]["change"]["after"]["policy"] = "changed"
    state_file.write_text(json.dumps({"plan": drifted_plan}), encoding="utf-8")
    log_file.write_text("", encoding="utf-8")
    bad = _run_wrapper(
        bin_dir, "apply", "stacks/15-secrets/prod", {"EXPECTED_PLAN_DIGEST": digest}
    )
    assert bad.returncode != 0
    assert "plan digest mismatch" in bad.stderr
    assert "apply " not in log_file.read_text(encoding="utf-8")

    # 3. Delete/replace requires exact CONFIRM_DESTROY_TARGETS.
    del_plan = {
        "resource_changes": [
            {
                "address": "vault_mount.kv",
                "mode": "managed",
                "type": "vault_mount",
                "name": "kv",
                "provider_name": "registry.opentofu.org/hashicorp/vault",
                "change": {"actions": ["delete"], "before": {}, "after": None},
            }
        ]
    }
    state_file.write_text(json.dumps({"plan": del_plan}), encoding="utf-8")
    dp = _run_wrapper(bin_dir, "plan-summary", "stacks/15-secrets/prod", {})
    assert dp.returncode == 0, dp.stderr
    assert "DESTROY_OR_REPLACE_TARGETS: vault_mount.kv" in dp.stdout
    del_digest = _extract_digest(dp.stdout)

    log_file.write_text("", encoding="utf-8")
    refused = _run_wrapper(
        bin_dir, "apply", "stacks/15-secrets/prod", {"EXPECTED_PLAN_DIGEST": del_digest}
    )
    assert refused.returncode != 0
    assert "confirm_destroy_targets" in refused.stderr
    assert "apply " not in log_file.read_text(encoding="utf-8")

    # Exact match proceeds with saved plan (no -auto-approve) and post-apply detailed-exitcode.
    ok = _run_wrapper(
        bin_dir,
        "apply",
        "stacks/15-secrets/prod",
        {
            "EXPECTED_PLAN_DIGEST": del_digest,
            "CONFIRM_DESTROY_TARGETS": "vault_mount.kv",
        },
    )
    assert ok.returncode == 0, ok.stdout + ok.stderr
    assert "PASS: post-apply zero-change plan verified" in ok.stdout
    calls = log_file.read_text(encoding="utf-8")
    assert "apply -input=false -no-color" in calls
    assert "-auto-approve" not in calls
    assert "-detailed-exitcode" in calls

    # 4. Incomplete apply and post-apply drift both exit non-zero loudly.
    state_file.write_text(json.dumps({"plan": del_plan, "apply_rc": 1}), encoding="utf-8")
    inc = _run_wrapper(
        bin_dir,
        "apply",
        "stacks/15-secrets/prod",
        {
            "EXPECTED_PLAN_DIGEST": del_digest,
            "CONFIRM_DESTROY_TARGETS": "vault_mount.kv",
        },
    )
    assert inc.returncode != 0
    assert "INCOMPLETE APPLY" in inc.stderr

    state_file.write_text(
        json.dumps({"plan": del_plan, "apply_rc": 0, "post_plan_rc": 2}), encoding="utf-8"
    )
    drift = _run_wrapper(
        bin_dir,
        "apply",
        "stacks/15-secrets/prod",
        {
            "EXPECTED_PLAN_DIGEST": del_digest,
            "CONFIRM_DESTROY_TARGETS": "vault_mount.kv",
        },
    )
    assert drift.returncode != 0
    assert "post-apply drift detected" in drift.stderr

    # 5. Zero-drift import and moved resource alter PLAN_DIGEST and print explicit lines.
    noop_only = {
        "resource_changes": [
            {
                "address": "vault_policy.staging_apps[\"canary:staging\"]",
                "mode": "managed",
                "type": "vault_policy",
                "name": "staging_apps",
                "change": {"actions": ["no-op"], "before": {"name": "x"}, "after": {"name": "x"}},
            }
        ]
    }
    state_file.write_text(json.dumps({"plan": noop_only}), encoding="utf-8")
    p_noop = _run_wrapper(bin_dir, "plan-summary", "stacks/15-secrets/prod", {})
    assert p_noop.returncode == 0, p_noop.stderr
    noop_digest = _extract_digest(p_noop.stdout)

    import_plan = {
        "resource_changes": [
            {
                "address": "vault_policy.staging_apps[\"canary:staging\"]",
                "mode": "managed",
                "type": "vault_policy",
                "name": "staging_apps",
                "change": {
                    "actions": ["no-op"],
                    "importing": {"id": "infra3-staging-canary-secret-id"},
                    "before": {"name": "x"},
                    "after": {"name": "x"},
                },
            }
        ]
    }
    state_file.write_text(json.dumps({"plan": import_plan}), encoding="utf-8")
    p_imp = _run_wrapper(bin_dir, "plan-summary", "stacks/15-secrets/prod", {})
    assert p_imp.returncode == 0, p_imp.stderr
    assert "import=1 noop=0" in p_imp.stdout
    assert '  import vault_policy.staging_apps["canary:staging"]' in p_imp.stdout
    assert "infra3-staging-canary-secret-id" not in p_imp.stdout + p_imp.stderr
    imp_digest = _extract_digest(p_imp.stdout)
    assert imp_digest != noop_digest

    log_file.write_text("", encoding="utf-8")
    imp_refused = _run_wrapper(
        bin_dir, "apply", "stacks/15-secrets/prod", {"EXPECTED_PLAN_DIGEST": noop_digest}
    )
    assert imp_refused.returncode != 0
    assert "plan digest mismatch" in imp_refused.stderr
    assert "apply " not in log_file.read_text(encoding="utf-8")

    move_plan = {
        "resource_changes": [
            {
                "address": "vault_policy.staging_apps[\"canary:staging\"]",
                "previous_address": "vault_policy.old_staging_canary",
                "mode": "managed",
                "type": "vault_policy",
                "name": "staging_apps",
                "change": {"actions": ["no-op"], "before": {"name": "x"}, "after": {"name": "x"}},
            }
        ]
    }
    state_file.write_text(json.dumps({"plan": move_plan}), encoding="utf-8")
    p_move = _run_wrapper(bin_dir, "plan-summary", "stacks/15-secrets/prod", {})
    assert p_move.returncode == 0, p_move.stderr
    assert "(from vault_policy.old_staging_canary)" in p_move.stdout
    assert _extract_digest(p_move.stdout) != noop_digest

    # 6. Forget requires explicit CONFIRM_DESTROY_TARGETS, and unknown actions fail closed.
    forget_plan = {
        "resource_changes": [
            {
                "address": "vault_mount.kv",
                "mode": "managed",
                "type": "vault_mount",
                "name": "kv",
                "change": {"actions": ["forget"], "before": {}, "after": None},
            }
        ]
    }
    state_file.write_text(json.dumps({"plan": forget_plan}), encoding="utf-8")
    p_fgt = _run_wrapper(bin_dir, "plan-summary", "stacks/15-secrets/prod", {})
    assert p_fgt.returncode == 0, p_fgt.stderr
    assert "forget=1" in p_fgt.stdout
    assert "DESTROY_OR_REPLACE_TARGETS: vault_mount.kv" in p_fgt.stdout
    fgt_digest = _extract_digest(p_fgt.stdout)

    log_file.write_text("", encoding="utf-8")
    fgt_refused = _run_wrapper(
        bin_dir, "apply", "stacks/15-secrets/prod", {"EXPECTED_PLAN_DIGEST": fgt_digest}
    )
    assert fgt_refused.returncode != 0
    assert "confirm_destroy_targets" in fgt_refused.stderr
    assert "apply " not in log_file.read_text(encoding="utf-8")

    unknown_plan = {
        "resource_changes": [
            {
                "address": "vault_mount.kv",
                "mode": "managed",
                "type": "vault_mount",
                "name": "kv",
                "change": {"actions": ["teleport"], "before": {}, "after": {}},
            }
        ]
    }
    state_file.write_text(json.dumps({"plan": unknown_plan}), encoding="utf-8")
    p_unk = _run_wrapper(bin_dir, "plan-summary", "stacks/15-secrets/prod", {})
    assert p_unk.returncode != 0
    assert "unsupported OpenTofu action sequence" in p_unk.stderr


def test_iac_workflow_enforces_plan_binding_and_single_stack_apply() -> None:
    wf = (ROOT / ".github" / "workflows" / "iac.yml").read_text(encoding="utf-8")
    assert "run-name:" in wf
    assert "target_sha:" in wf
    assert "expected_plan_digest:" in wf
    assert "confirm_destroy_targets:" in wf
    assert "wave3-prod-bundle may only run plan-summary" in wf
    assert "for check_sha in \"$SHA\" \"$IAC_SHA\"" in wf
    assert 'cp .github/actions/iac/run_iac_stack.sh "$RUNNER_TEMP/run_iac_stack.sh"' in wf
    assert 'cp scripts/run_iac_stack.sh "$RUNNER_TEMP/run_iac_stack.sh"' not in wf
    assert 'bash scripts/run_iac_stack.sh "$TARGET_ACTION"' not in wf


def test_codeowners_locked_wrappers_and_foundation_firewall_triggers() -> None:
    co_action = ROOT / ".github" / "actions" / "iac" / "run_iac_stack.sh"
    script_iac = ROOT / "scripts" / "run_iac_stack.sh"
    assert co_action.is_file() and os.access(co_action, os.X_OK)
    assert co_action.read_bytes() == script_iac.read_bytes(), (
        ".github/actions/iac/run_iac_stack.sh and scripts/run_iac_stack.sh must stay identical"
    )

    co_fnd = ROOT / "stacks" / "00-foundation" / "run.sh"
    script_fnd = ROOT / "scripts" / "run_00_foundation.sh"
    assert co_fnd.is_file() and os.access(co_fnd, os.X_OK)
    assert co_fnd.read_bytes() == script_fnd.read_bytes(), (
        "stacks/00-foundation/run.sh and scripts/run_00_foundation.sh must stay identical"
    )
    fnd_text = co_fnd.read_text(encoding="utf-8")
    assert "-auto-approve" not in fnd_text
    assert "--expected-plan-digest" in fnd_text
    assert "--confirm-destroy-targets" in fnd_text
    assert "verify_pve_vm_firewalls" in fnd_text

    fw_ast = hcl2.loads(
        (ROOT / "stacks" / "00-foundation" / "firewall.tf").read_text(encoding="utf-8")
    )
    fw_res = _extract_resource_map(fw_ast)
    for rtype, rname in (
        ("proxmox_virtual_environment_firewall_options", "disposable"),
        ("proxmox_virtual_environment_firewall_ipset", "disposable_net0"),
        ("proxmox_virtual_environment_firewall_ipset", "gateway_net1"),
        ("proxmox_virtual_environment_firewall_rules", "gateway"),
        ("proxmox_virtual_environment_firewall_rules", "disposable"),
    ):
        lc = fw_res[(rtype, rname)].get("lifecycle") or ()
        assert any(
            isinstance(b, dict)
            and "proxmox_virtual_environment_vm.disposable"
            in str(b.get("replace_triggered_by"))
            for b in lc
        ), f"{rtype}.{rname} must bind replace_triggered_by to disposable VM"

    vms_text = (ROOT / "stacks" / "00-foundation" / "vms.tf").read_text(encoding="utf-8")
    assert "domain  = local.internal_domain" in vms_text
    assert "domain  = local.domain" not in vms_text


def test_validate_workflows_rejects_duplicate_yaml_keys(tmp_path: Path) -> None:
    from lib.hygiene import validate_workflows

    wf_dir = tmp_path / ".github" / "workflows"
    wf_dir.mkdir(parents=True)
    (wf_dir / "dup.yml").write_text(
        "name: dup\non: push\njobs:\n  j:\n    runs-on: ubuntu-latest\n"
        "    steps:\n      - uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262\n"
        "        with:\n"
        "          persist-credentials: false\n"
        "          persist-credentials: false\n",
        encoding="utf-8",
    )
    errs = validate_workflows(tmp_path)
    assert any("duplicate key" in e for e in errs), errs


def test_run_iac_stack_copied_to_runner_temp_honors_repo_root(tmp_path: Path) -> None:
    fake_runner_temp = tmp_path / "runner_temp"
    fake_runner_temp.mkdir()
    copied = fake_runner_temp / "run_iac_stack.sh"
    shutil.copy2(ROOT / "scripts" / "run_iac_stack.sh", copied)
    copied.chmod(0o755)

    state_file = tmp_path / "state.json"
    log_file = tmp_path / "tofu.log"
    state_file.write_text(json.dumps({"plan": {"resource_changes": []}}), encoding="utf-8")
    bin_dir = _make_stub_tofu(tmp_path, state_file, log_file)

    env = dict(os.environ)
    env["PATH"] = f"{bin_dir}:{env['PATH']}"
    env["PLAN_DIGEST_KEY"] = "unit-test-hmac-key"
    env["GITHUB_WORKSPACE"] = str(ROOT)
    env.pop("REPO_ROOT", None)

    res = subprocess.run(
        ["bash", str(copied), "plan-summary", "stacks/15-secrets/prod"],
        env=env,
        capture_output=True,
        text=True,
    )
    assert res.returncode == 0, res.stderr
    assert f"-chdir={ROOT / 'stacks/15-secrets/prod'}" in log_file.read_text(encoding="utf-8")


def test_15_secrets_stateful_mounts_prevent_destroy_and_exhaustive_check(tmp_path: Path) -> None:
    from lib.formal import load_laws, load_ratchet, verify_repo
    from lib.ssot import FACTS_PATH, load_facts

    prod_ast = hcl2.loads((ROOT / "stacks/15-secrets/prod/main.tf").read_text(encoding="utf-8"))
    prod_res = _extract_resource_map(prod_ast)

    for stateful in (("vault_mount", "kv"), ("vault_auth_backend", "approle")):
        lc = prod_res[stateful].get("lifecycle") or ()
        assert any(isinstance(b, dict) and b.get("prevent_destroy") is True for b in lc), (
            f"{stateful} must set lifecycle.prevent_destroy = true"
        )

    # Per-app roles must remain replaceable/removable without locking OpenTofu.
    for role_key in (
        ("vault_approle_auth_backend_role", "prod_apps"),
        ("vault_approle_auth_backend_role", "staging_apps"),
    ):
        lc = prod_res[role_key].get("lifecycle") or ()
        assert not any(isinstance(b, dict) and b.get("prevent_destroy") is True for b in lc), (
            f"{role_key} must not lock lifecycle.prevent_destroy = true"
        )

    # Negative check (a): removing prevent_destroy from vault_mount.kv fails R-021 [V-M2-02].
    def _clone_stacks(dst: Path) -> None:
        shutil.copytree(ROOT / "stacks", dst / "stacks")
        (dst / "scripts").mkdir(parents=True)
        shutil.copy2(
            ROOT / "scripts" / "ansible_pull_run.sh", dst / "scripts" / "ansible_pull_run.sh"
        )

    facts, laws, ratchet = load_facts(FACTS_PATH), load_laws(), load_ratchet()
    co_path = ROOT / ".github" / "CODEOWNERS"

    case_a = tmp_path / "missing_pd"
    _clone_stacks(case_a)
    tf_a = case_a / "stacks/15-secrets/prod/main.tf"
    tf_a.write_text(
        tf_a.read_text(encoding="utf-8").replace(
            "prevent_destroy = true", "prevent_destroy = false", 1
        ),
        encoding="utf-8",
    )
    vr_a = verify_repo(facts, laws, ratchet, codeowners_path=co_path, root=case_a)
    assert any(
        e.startswith("R-021 [V-M2-02]:") and "vault_mount.kv:missing_prevent_destroy" in e
        for e in vr_a.hard_errors
    ), f"expected R-021 [V-M2-02] failure for missing prevent_destroy, got {vr_a.hard_errors}"

    # Negative check (b): unclassified resource type fails R-021 [V-M2-02].
    case_b = tmp_path / "unclassified"
    _clone_stacks(case_b)
    (case_b / "stacks/15-secrets/prod/extra.tf").write_text(
        'resource "aws_s3_bucket" "x" {}\n', encoding="utf-8"
    )
    vr_b = verify_repo(facts, laws, ratchet, codeowners_path=co_path, root=case_b)
    assert any(
        e.startswith("R-021 [V-M2-02]:") and "aws_s3_bucket.x:unclassified_resource_type" in e
        for e in vr_b.hard_errors
    ), f"expected R-021 [V-M2-02] failure for unclassified resource, got {vr_b.hard_errors}"
