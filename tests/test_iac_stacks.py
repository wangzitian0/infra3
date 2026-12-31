"""Static contract and isolation tests for modules/stack, 10-base, and 15-secrets."""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

import hcl2
import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]

def _all_tf_text(rel_dir: str) -> str:
    base = ROOT / rel_dir
    return "\n".join(p.read_text(encoding="utf-8") for p in sorted(base.rglob("*.tf")))


def test_modules_stack_sdk_env_is_the_sdk_contract_and_escapes_dollars() -> None:
    from formal.model.extractors.env_deploy import _env_keys, _parse
    from formal.model.extractors.env_sdk import load_sdk_contract

    sdk, errs = load_sdk_contract(ROOT)
    assert errs == [] and sdk is not None
    known = set(sdk.fields) | set(sdk.shared_sensitive)  # the vendored SDK schema, not a copy
    declared, _ = _env_keys(_parse(ROOT / "modules" / "stack" / "variables.tf"), ("sdk_env",))
    rendered, _ = _env_keys(_parse(ROOT / "modules" / "stack" / "main.tf"), ("rendered_env",))
    assert declared == rendered, "variables.tf and rendered_env must list the same keys"
    assert sorted(declared - known) == [], "sdk_env declares a key the SDK schema does not know"
    must = {n for n, f in sdk.fields.items() if f["required"] or f["group"] == "runtime_identity"}
    assert sorted(must - declared) == [], "modules/stack dropped a required or identity SDK key"
    mod_text = _all_tf_text("modules/stack")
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
    assert 'decision   = "allow"' in base_text
    assert 'decision   = "bypass"' not in base_text
    assert 'resource "cloudflare_zero_trust_access_application" "browser_endpoints"' in base_text
    assert 'resource "cloudflare_zero_trust_access_service_token" "watchdog"' in base_text
    assert "cloudflare_zone_ids" in base_text
    assert 'r.hostname == z_dom || endswith(r.hostname, ".${z_dom}")' in base_text
    assert "local.facts.public_routes" in base_text
    for forbidden in ("xiaozai00", "cat00", "cat01", "cat02", "ops00"):
        assert forbidden not in base_text
    assert "default     = []" in base_text

    plat_text = _all_tf_text("stacks/20-platform")
    assert 'local.names.instances["portal:production"].domain' in plat_text
    assert 'status.${local.facts.domain}' not in plat_text
    names_data = json.loads((ROOT / "names.json").read_text(encoding="utf-8"))
    assert names_data["instances"]["portal:production"]["machine"] == "data00"
    assert "setsubtract(local.active_public_route_keys" in base_text
    assert "alltrue([for k, m in local.route_zone_matches : length(m) == 1])" in base_text
    assert "for_each = local.managed_routes" in base_text
    assert "local.zone_cnames" not in base_text
    iac_wf = (ROOT / ".github" / "workflows" / "iac.yml").read_text(encoding="utf-8")
    assert "print-tf-encryption stacks/10-base/nodes" in iac_wf


def test_15_secrets_state_split_and_cross_env_deny_policies() -> None:
    prod_text = _all_tf_text("stacks/15-secrets/prod")
    assert not (ROOT / "stacks/15-secrets/nonprod").exists()
    assert "import {" not in prod_text
    assert 'bucket                      = "infra3-state-prod"' in prod_text
    assert 'key                         = "stacks/15-secrets/prod/terraform.tfstate"' in prod_text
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
        ["bash", str(ROOT / ".github" / "actions" / "iac" / "run_iac_stack.sh"), "fmt-check"],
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
    bin_dir: Path,
    action: str,
    stack: str,
    extra_env: dict[str, str],
    plan_file: Path | None = None,
) -> subprocess.CompletedProcess[str]:
    env = dict(os.environ)
    env["PATH"] = f"{bin_dir}:{env['PATH']}"
    env["STATE_ENCRYPTION_KEY"] = "a" * 32
    env.pop("EXPECTED_PLAN_SHA256", None)
    env.pop("CONFIRM_DESTROY_TARGETS", None)
    env.update(extra_env)
    cmd = ["bash", str(ROOT / ".github" / "actions" / "iac" / "run_iac_stack.sh"), action, stack]
    if plan_file is not None:
        cmd.append(str(plan_file))
    return subprocess.run(cmd, env=env, capture_output=True, text=True)


def _extract_sha256(output: str) -> str:
    m = re.search(r"^PLAN_SHA256: ([0-9a-f]{64})$", output, re.MULTILINE)
    assert m is not None, f"missing PLAN_SHA256 in:\n{output}"
    return m.group(1)


def test_run_iac_stack_uses_native_tofu_plan_encryption_end_to_end(tmp_path: Path) -> None:
    if shutil.which("tofu") is None:
        pytest.skip("tofu CLI not installed")
    fake_repo = tmp_path / "repo"
    stack = fake_repo / "stacks" / "99-enc"
    stack.mkdir(parents=True)
    (stack / "main.tf").write_text(
        'variable "secret_val" {\n  type = string\n  sensitive = true\n}\n'
        'output "out" {\n  value = var.secret_val\n  sensitive = true\n}\n',
        encoding="utf-8",
    )
    wrapper = ROOT / ".github" / "actions" / "iac" / "run_iac_stack.sh"
    plan_out = tmp_path / "encrypted.tfplan"
    canary_val = "CANARY_" + ("Z" * 24)
    base_env = {
        **os.environ,
        "REPO_ROOT": str(fake_repo),
        "STATE_ENCRYPTION_KEY": "a" * 32,
        "TF_VAR_secret_val": canary_val,
    }
    p = subprocess.run(
        ["bash", str(wrapper), "plan-summary", "stacks/99-enc", str(plan_out)],
        env=base_env,
        capture_output=True,
        text=True,
    )
    assert p.returncode == 0, p.stderr
    assert canary_val.encode("utf-8") not in plan_out.read_bytes()
    sha = _extract_sha256(p.stdout)

    wrong_key = subprocess.run(
        ["bash", str(wrapper), "apply", "stacks/99-enc", str(plan_out)],
        env={
            **base_env,
            "STATE_ENCRYPTION_KEY": "b" * 32,
            "EXPECTED_PLAN_SHA256": sha,
        },
        capture_output=True,
        text=True,
    )
    assert wrong_key.returncode != 0

    wrong_sha = subprocess.run(
        ["bash", str(wrapper), "apply", "stacks/99-enc", str(plan_out)],
        env={
            **base_env,
            "PLAN_BIND_SHA": "0" * 40,
            "EXPECTED_PLAN_SHA256": sha,
        },
        capture_output=True,
        text=True,
    )
    assert wrong_sha.returncode != 0

    ok = subprocess.run(
        ["bash", str(wrapper), "apply", "stacks/99-enc", str(plan_out)],
        env={**base_env, "EXPECTED_PLAN_SHA256": sha},
        capture_output=True,
        text=True,
    )
    assert ok.returncode == 0, ok.stdout + ok.stderr


def test_run_iac_stack_binds_apply_to_plan_sha256_and_destroy_targets(tmp_path: Path) -> None:
    state_file = tmp_path / "state.json"
    log_file = tmp_path / "tofu.log"
    plan_file = tmp_path / "saved.tfplan"
    valid_staging_policy = (
        'path "kv/data/canary/staging/*" {\n  capabilities = ["read"]\n}\n'
        "# secret-attribute-never-print\n"
    )
    base_plan = {
        "resource_changes": [
            {
                "address": 'vault_policy.staging_apps["canary:staging"]',
                "mode": "managed",
                "type": "vault_policy",
                "name": "staging_apps",
                "index": "canary:staging",
                "provider_name": "registry.opentofu.org/hashicorp/vault",
                "change": {
                    "actions": ["create"],
                    "before": None,
                    "after": {
                        "name": "infra3-staging-canary",
                        "policy": valid_staging_policy,
                    },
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

    # 1. plan-summary prints counts, names, PLAN_SHA256, and omits secret attribute values.
    p = _run_wrapper(bin_dir, "plan-summary", "stacks/15-secrets/prod", {}, plan_file)
    assert p.returncode == 0, p.stderr
    assert (
        "SUMMARY: create=1 update=0 replace=0 delete=0 forget=0 import=0 move=0 noop=1"
        in p.stdout
    )
    assert '  create vault_policy.staging_apps["canary:staging"]' in p.stdout
    assert "DESTROY_OR_REPLACE_TARGETS: none" in p.stdout
    assert "secret-attribute-never-print" not in p.stdout + p.stderr
    sha = _extract_sha256(p.stdout)

    # 2. Tampered plan file -> apply refuses before invoking tofu apply.
    tampered = tmp_path / "tampered.tfplan"
    tampered.write_text(plan_file.read_text(encoding="utf-8") + "\n", encoding="utf-8")
    log_file.write_text("", encoding="utf-8")
    bad = _run_wrapper(
        bin_dir,
        "apply",
        "stacks/15-secrets/prod",
        {"EXPECTED_PLAN_SHA256": sha},
        tampered,
    )
    assert bad.returncode != 0
    assert "plan sha256 mismatch" in bad.stderr
    assert "apply " not in log_file.read_text(encoding="utf-8")

    # 3. Delete/replace/forget of replaceable stateless resource requires CONFIRM_DESTROY_TARGETS.
    del_target = 'vault_policy.staging_apps["canary:staging"]'
    del_plan = {
        "resource_changes": [
            {
                "address": del_target,
                "mode": "managed",
                "type": "vault_policy",
                "name": "staging_apps",
                "index": "canary:staging",
                "change": {"actions": ["delete"], "before": {}, "after": None},
            }
        ]
    }
    state_file.write_text(json.dumps({"plan": del_plan}), encoding="utf-8")
    dp = _run_wrapper(bin_dir, "plan-summary", "stacks/15-secrets/prod", {}, plan_file)
    assert dp.returncode == 0, dp.stderr
    assert f"DESTROY_OR_REPLACE_TARGETS: {del_target}" in dp.stdout
    del_sha = _extract_sha256(dp.stdout)

    log_file.write_text("", encoding="utf-8")
    refused = _run_wrapper(
        bin_dir,
        "apply",
        "stacks/15-secrets/prod",
        {"EXPECTED_PLAN_SHA256": del_sha},
        plan_file,
    )
    assert refused.returncode != 0
    assert "confirm_destroy_targets" in refused.stderr
    assert "apply " not in log_file.read_text(encoding="utf-8")

    ok = _run_wrapper(
        bin_dir,
        "apply",
        "stacks/15-secrets/prod",
        {"EXPECTED_PLAN_SHA256": del_sha, "CONFIRM_DESTROY_TARGETS": del_target},
        plan_file,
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
        {"EXPECTED_PLAN_SHA256": del_sha, "CONFIRM_DESTROY_TARGETS": del_target},
        plan_file,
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
        {"EXPECTED_PLAN_SHA256": del_sha, "CONFIRM_DESTROY_TARGETS": del_target},
        plan_file,
    )
    assert drift.returncode != 0
    assert "post-apply drift detected" in drift.stderr

    # 5. Import, move, forget, and unknown action sequences behave deterministically.
    import_move_plan = {
        "resource_changes": [
            {
                "address": "vault_policy.imp",
                "change": {"actions": ["no-op"], "importing": {"id": "secret-import-id"}},
            },
            {
                "address": "vault_policy.new",
                "previous_address": "vault_policy.old",
                "change": {"actions": ["no-op"]},
            },
        ]
    }
    state_file.write_text(json.dumps({"plan": import_move_plan}), encoding="utf-8")
    p_im = _run_wrapper(bin_dir, "plan-summary", "stacks/15-secrets/prod", {}, plan_file)
    assert p_im.returncode == 0, p_im.stderr
    assert "import=1 move=1 noop=0" in p_im.stdout
    assert "  import vault_policy.imp" in p_im.stdout
    assert "  move vault_policy.new (from vault_policy.old)" in p_im.stdout
    assert "secret-import-id" not in p_im.stdout + p_im.stderr

    # 6. Formal plan check in run_iac_stack.sh blocks stateful mount deletion and path "*" policy.
    kv_del_plan = {
        "resource_changes": [
            {
                "address": "vault_mount.kv",
                "mode": "managed",
                "type": "vault_mount",
                "name": "kv",
                "change": {"actions": ["delete"], "before": {}, "after": None},
            }
        ]
    }
    state_file.write_text(json.dumps({"plan": kv_del_plan}), encoding="utf-8")
    p_kv = _run_wrapper(bin_dir, "plan-summary", "stacks/15-secrets/prod", {}, plan_file)
    assert p_kv.returncode != 0
    assert "R-021 [V-M2-02]" in p_kv.stdout + p_kv.stderr

    star_pol_plan = {
        "resource_changes": [
            {
                "address": 'vault_policy.staging_apps["canary:staging"]',
                "mode": "managed",
                "type": "vault_policy",
                "name": "staging_apps",
                "index": "canary:staging",
                "change": {
                    "actions": ["update"],
                    "before": {},
                    "after": {
                        "name": "infra3-staging-canary",
                        "policy": 'path "*" {\n  capabilities = ["read"]\n}\n',
                    },
                },
            }
        ]
    }
    state_file.write_text(json.dumps({"plan": star_pol_plan}), encoding="utf-8")
    p_star = _run_wrapper(bin_dir, "plan-summary", "stacks/15-secrets/prod", {}, plan_file)
    assert p_star.returncode != 0
    assert "R-011 [V-M2-01]" in p_star.stdout + p_star.stderr

    unknown_plan = {
        "resource_changes": [
            {"address": "vault_mount.kv", "change": {"actions": ["teleport"]}}
        ]
    }
    state_file.write_text(json.dumps({"plan": unknown_plan}), encoding="utf-8")
    p_unk = _run_wrapper(bin_dir, "plan-summary", "stacks/15-secrets/prod", {}, plan_file)
    assert p_unk.returncode != 0
    assert "unsupported OpenTofu action sequence" in p_unk.stderr


def test_apply_refuses_a_change_set_the_release_pr_did_not_record(tmp_path: Path) -> None:
    state_file, log_file, plan_file = (tmp_path / n for n in ("s.json", "tofu.log", "p.tfplan"))
    # One change that the formal plan check accepts.
    policy = 'path "kv/data/canary/staging/*" {\n  capabilities = ["read"]\n}\n'
    after = {"name": "infra3-staging-canary", "policy": policy}
    resource = {
        "address": 'vault_policy.staging_apps["canary:staging"]',
        "mode": "managed",
        "type": "vault_policy",
        "name": "staging_apps",
        "index": "canary:staging",
        "provider_name": "registry.opentofu.org/hashicorp/vault",
        "change": {"actions": ["create"], "before": None, "after": after},
    }
    state_file.write_text(json.dumps({"plan": {"resource_changes": [resource]}}), encoding="utf-8")
    bin_dir = _make_stub_tofu(tmp_path, state_file, log_file)
    stack, head, bind = "stacks/15-secrets/prod", "d" * 40, "c" * 40
    gh = bin_dir / "gh"
    gh.write_text(
        f"""#!/usr/bin/env python3
import json, os, sys
path = next(a for a in sys.argv[1:] if a.startswith("repos/"))
if path.endswith("/pulls"):
    pr = {{"number": 7, "merged_at": "2026-12-26T00:00:00Z", "base": {{"ref": "main"}}}}
    print(json.dumps([{{**pr, "head": {{"sha": {head!r}}}, "merge_commit_sha": "b" * 40}}]))
elif "/files" in path:
    print(json.dumps([{{"filename": "production.json"}}]))
else:
    marker = "- Plan changeset (`{stack}` head=`{head}` iac=`{bind}`): `%s`"
    bot = {{"login": "github-actions[bot]"}}
    body = marker % os.environ["STUB_RECORDED"]
    print(json.dumps([{{"user": bot, "updated_at": "2026-12-25T00:00:00Z", "body": body}}]))
""",
        encoding="utf-8",
    )
    gh.chmod(0o755)

    planned = _run_wrapper(bin_dir, "plan-summary", stack, {}, plan_file)
    assert planned.returncode == 0, planned.stderr
    actual = _run_wrapper(bin_dir, "plan-changeset-sha256", str(plan_file), {}).stdout.strip()
    env = {
        "EXPECTED_PLAN_SHA256": _extract_sha256(planned.stdout),
        "REQUIRE_PR_CHANGESET_MATCH": "1",
        "GITHUB_TOKEN": "stub-token",
        "REPO": "owner/repo",
        "GITHUB_COMMIT_SHA": "b" * 40,
        "PLAN_BIND_SHA": bind,
        # A value from the environment must not stand in for the release PR.
        "EXPECTED_CHANGESET_SHA256": actual,
        "EXPECTED_PR_HEAD_SHA": "e" * 40,
    }

    for recorded, applies in (("0" * 64, False), (actual, True)):
        log_file.write_text("", encoding="utf-8")
        done = _run_wrapper(bin_dir, "apply", stack, {**env, "STUB_RECORDED": recorded}, plan_file)
        assert (done.returncode == 0) is applies, done.stderr
        assert ("apply " in log_file.read_text(encoding="utf-8")) is applies


def test_iac_workflow_enforces_encrypted_plan_artifact_and_single_stack_apply() -> None:
    wf = (ROOT / ".github" / "workflows" / "iac.yml").read_text(encoding="utf-8")
    assert "run-name:" in wf
    assert "target_sha:" in wf
    assert "plan_run_id:" in wf
    assert "expected_plan_sha256:" in wf
    assert "confirm_destroy_targets:" in wf
    assert "wave3-prod-bundle may only run plan-summary" in wf
    assert 'for check_sha in "$SHA" "$IAC_SHA"' in wf
    assert 'cp .github/actions/iac/run_iac_stack.sh "$RUNNER_TEMP/run_iac_stack.sh"' in wf
    assert "scripts/run_iac_stack.sh" not in wf


def test_codeowners_locked_wrappers_and_foundation_firewall_triggers() -> None:
    co_action = ROOT / ".github" / "actions" / "iac" / "run_iac_stack.sh"
    assert co_action.is_file() and os.access(co_action, os.X_OK)
    assert not (ROOT / "scripts" / "run_iac_stack.sh").exists()

    co_fnd = ROOT / "stacks" / "00-foundation" / "run.sh"
    assert co_fnd.is_file() and os.access(co_fnd, os.X_OK)
    assert not (ROOT / "scripts" / "run_00_foundation.sh").exists()

    fnd_text = co_fnd.read_text(encoding="utf-8")
    assert "-auto-approve" not in fnd_text
    assert "op://\\" in fnd_text
    assert "--expected-plan-sha256" in fnd_text
    assert "--confirm-destroy-targets" in fnd_text
    assert "TF_ENCRYPTION" in fnd_text
    assert "verify_pve_vm_firewalls" in fnd_text

    fw_raw = (ROOT / "stacks" / "00-foundation" / "firewall.tf").read_text(encoding="utf-8")
    fw_ast = hcl2.loads(fw_raw)
    assert not fw_ast.get("moved"), "completed one-time moved {} blocks must be retired"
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
    shutil.copy2(ROOT / ".github" / "actions" / "iac" / "run_iac_stack.sh", copied)
    copied.chmod(0o755)
    # The workflows keep the plan policies beside their copy of the wrapper.
    shutil.copytree(ROOT / ".github" / "actions" / "iac" / "policy", fake_runner_temp / "policy")

    state_file = tmp_path / "state.json"
    log_file = tmp_path / "tofu.log"
    noop_kv = {
        "address": "vault_mount.kv",
        "type": "vault_mount",
        "name": "kv",
        "change": {"actions": ["no-op"], "before": {}, "after": {}},
    }
    state_file.write_text(json.dumps({"plan": {"resource_changes": [noop_kv]}}), encoding="utf-8")
    bin_dir = _make_stub_tofu(tmp_path, state_file, log_file)

    env = dict(os.environ)
    env["PATH"] = f"{bin_dir}:{env['PATH']}"
    env["STATE_ENCRYPTION_KEY"] = "a" * 32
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

    # Poisoned cwd/formal (detached .iac checkout) must not shadow INFRA3_FORMAL_ROOT.
    detached_cwd = tmp_path / "detached_iac"
    (detached_cwd / "formal" / "model").mkdir(parents=True)
    (detached_cwd / "formal" / "__init__.py").write_text(
        'raise RuntimeError("cwd shadowed INFRA3_FORMAL_ROOT")\n', encoding="utf-8"
    )
    (detached_cwd / "formal" / "model" / "__init__.py").write_text(
        'raise RuntimeError("cwd shadowed INFRA3_FORMAL_ROOT")\n', encoding="utf-8"
    )
    plan_json_path = tmp_path / "noop_plan.json"
    plan_json_path.write_text(
        json.dumps({"resource_changes": [noop_kv]}), encoding="utf-8"
    )
    env_shadow = dict(env)
    env_shadow["INFRA3_FORMAL_ROOT"] = str(ROOT)
    env_shadow["INFRA3_FORMAL_PYTHON"] = sys.executable
    res_shadow = subprocess.run(
        [
            "bash",
            str(copied),
            "verify-formal-plan",
            "stacks/15-secrets/prod",
            str(plan_json_path),
        ],
        cwd=str(detached_cwd),
        env=env_shadow,
        capture_output=True,
        text=True,
    )
    assert res_shadow.returncode == 0, res_shadow.stdout + res_shadow.stderr

    # Custom REPO_ROOT without lib/ or .venv (e.g. isolated stack test) resolves wrapper repo .venv.
    bare_repo = tmp_path / "bare_repo"
    (bare_repo / "stacks" / "99-enc").mkdir(parents=True)
    res_bare = subprocess.run(
        [
            "bash",
            str(ROOT / ".github" / "actions" / "iac" / "run_iac_stack.sh"),
            "verify-formal-plan",
            "stacks/99-enc",
            str(plan_json_path),
        ],
        env={"PATH": "/usr/bin:/bin", "REPO_ROOT": str(bare_repo)},
        capture_output=True,
        text=True,
    )
    assert res_bare.returncode == 0, res_bare.stdout + res_bare.stderr
    assert "FORMAL_PLAN_CHECK: NOT_COVERED (stacks/99-enc)" in res_bare.stdout


@pytest.mark.proof
def test_15_secrets_stateful_mounts_prevent_destroy_and_exhaustive_check(tmp_path: Path) -> None:
    from formal.engine import load_laws, load_ratchet, verify_repo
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
        ("vault_approle_auth_backend_role", "ci_monitoring"),
    ):
        lc = prod_res[role_key].get("lifecycle") or ()
        assert not any(isinstance(b, dict) and b.get("prevent_destroy") is True for b in lc), (
            f"{role_key} must not lock lifecycle.prevent_destroy = true"
        )
    assert ("vault_policy", "ci_monitoring") in prod_res
    assert _unquote_hcl_str(
        prod_res[("vault_approle_auth_backend_role", "ci_monitoring")].get("token_type")
    ) == "batch"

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


def test_tf_encryption_migrates_and_encrypts_state_across_commits(tmp_path: Path) -> None:
    tofu_bin = shutil.which("tofu")
    if tofu_bin is None:
        pytest.skip("tofu binary not installed")

    stack_dir = tmp_path / "stacks" / "demo"
    stack_dir.mkdir(parents=True)
    secret_marker = "sensitive_deploy_private_key_marker_98765"
    (stack_dir / "main.tf").write_text(
        f'output "deploy_key" {{\n  value     = "{secret_marker}"\n  sensitive = true\n}}\n',
        encoding="utf-8",
    )
    subprocess.run([tofu_bin, f"-chdir={stack_dir}", "init", "-input=false"], check=True)
    # 1. Start from legacy unencrypted .tfstate (simulating pre-migration R2 state).
    subprocess.run(
        [tofu_bin, f"-chdir={stack_dir}", "apply", "-auto-approve", "-input=false"], check=True
    )
    state_path = stack_dir / "terraform.tfstate"
    assert secret_marker in state_path.read_text(encoding="utf-8")

    # 2. Load real TF_ENCRYPTION from run_iac_stack.sh at commit A and apply.
    wrapper = ROOT / ".github" / "actions" / "iac" / "run_iac_stack.sh"

    def _env_for(commit_sha: str, key: str) -> dict[str, str]:
        tf_enc = subprocess.check_output(
            ["bash", str(wrapper), "print-tf-encryption", "stacks/demo"],
            env={
                **os.environ,
                "REPO_ROOT": str(ROOT),
                "STATE_ENCRYPTION_KEY": key,
                "PLAN_BIND_SHA": commit_sha,
            },
            text=True,
        )
        return {**os.environ, "TF_ENCRYPTION": tf_enc}

    env_commit1 = _env_for("1" * 40, "k" * 32)
    plan1 = tmp_path / "p1.tfplan"
    subprocess.run(
        [tofu_bin, f"-chdir={stack_dir}", "plan", "-input=false", f"-out={plan1}"],
        env=env_commit1,
        check=True,
    )
    subprocess.run(
        [tofu_bin, f"-chdir={stack_dir}", "apply", "-input=false", str(plan1)],
        env=env_commit1,
        check=True,
    )
    migrated_raw = state_path.read_text(encoding="utf-8")
    assert secret_marker not in migrated_raw
    assert '"encrypted_data"' in migrated_raw

    # 3. Advancing commit SHA decrypts state via stable state_key while blocking old plan replay.
    env_commit2 = _env_for("2" * 40, "k" * 32)
    replay = subprocess.run(
        [tofu_bin, f"-chdir={stack_dir}", "show", "-json", str(plan1)],
        env=env_commit2,
        capture_output=True,
    )
    assert replay.returncode != 0
    subprocess.run(
        [tofu_bin, f"-chdir={stack_dir}", "plan", "-input=false", "-detailed-exitcode"],
        env=env_commit2,
        check=True,
    )

    # 4. Wrong state key fails closed even with unencrypted fallback block present.
    env_wrong = _env_for("2" * 40, "w" * 32)
    wrong_res = subprocess.run(
        [tofu_bin, f"-chdir={stack_dir}", "plan", "-input=false"],
        env=env_wrong,
        capture_output=True,
    )
    assert wrong_res.returncode != 0

    # 5. State written with legacy state_key (R2 key) decrypts via fallback, re-encrypts
    #    onto dedicated_state_key, and survives R2 key rotation.
    legacy_stack = tmp_path / "legacy_stack"
    legacy_stack.mkdir()
    (legacy_stack / "main.tf").write_text(
        f'output "secret_out" {{\n  value = "{secret_marker}"\n  sensitive = true\n}}\n',
        encoding="utf-8",
    )
    legacy_key = "r" * 32
    rotated_key = "x" * 32
    legacy_enc = (
        'key_provider "pbkdf2" "state_key" {\n'
        f'  passphrase = "{legacy_key}:state:stacks/demo"\n'
        "}\n"
        'method "aes_gcm" "state_method" {\n'
        "  keys = key_provider.pbkdf2.state_key\n"
        "}\n"
        "state {\n"
        "  method = method.aes_gcm.state_method\n"
        "}\n"
    )
    env_legacy = {**os.environ, "TF_ENCRYPTION": legacy_enc}
    subprocess.run(
        [tofu_bin, f"-chdir={legacy_stack}", "init", "-backend=false", "-input=false"],
        env=env_legacy,
        check=True,
    )
    subprocess.run(
        [tofu_bin, f"-chdir={legacy_stack}", "apply", "-auto-approve", "-input=false"],
        env=env_legacy,
        check=True,
    )
    tf_enc_mig = subprocess.check_output(
        ["bash", str(wrapper), "print-tf-encryption", "stacks/demo"],
        env={
            **os.environ,
            "REPO_ROOT": str(ROOT),
            "STATE_ENCRYPTION_KEY": "d" * 32,
            "AWS_SECRET_ACCESS_KEY": legacy_key,
            "PLAN_BIND_SHA": "3" * 40,
        },
        text=True,
    )
    subprocess.run(
        [tofu_bin, f"-chdir={legacy_stack}", "apply", "-auto-approve", "-input=false"],
        env={**os.environ, "TF_ENCRYPTION": tf_enc_mig},
        check=True,
    )
    tf_enc_rot = subprocess.check_output(
        ["bash", str(wrapper), "print-tf-encryption", "stacks/demo"],
        env={
            **os.environ,
            "REPO_ROOT": str(ROOT),
            "STATE_ENCRYPTION_KEY": "d" * 32,
            "AWS_SECRET_ACCESS_KEY": rotated_key,
            "PLAN_BIND_SHA": "4" * 40,
        },
        text=True,
    )
    subprocess.run(
        [tofu_bin, f"-chdir={legacy_stack}", "plan", "-input=false", "-detailed-exitcode"],
        env={**os.environ, "TF_ENCRYPTION": tf_enc_rot},
        check=True,
    )


def test_run_iac_stack_state_encryption_key_fallback_and_pr_plan(tmp_path: Path) -> None:
    state_file = tmp_path / "state.json"
    log_file = tmp_path / "tofu.log"
    tfcmt_log = tmp_path / "tfcmt.log"
    secret_val = "NEVER_LEAK_PR_PLAN_ATTRIBUTE"
    valid_plan = {
        "resource_changes": [
            {
                "address": 'vault_policy.staging_apps["canary:staging"]',
                "mode": "managed",
                "type": "vault_policy",
                "name": "staging_apps",
                "index": "canary:staging",
                "change": {
                    "actions": ["create"],
                    "before": None,
                    "after": {
                        "name": "infra3-staging-canary",
                        "policy": (
                            'path "kv/data/canary/staging/*" {\n'
                            '  capabilities = ["read"]\n'
                            f"}}\n# {secret_val}\n"
                        ),
                    },
                },
            }
        ]
    }
    state_file.write_text(json.dumps({"plan": valid_plan}), encoding="utf-8")
    bin_dir = _make_stub_tofu(tmp_path, state_file, log_file)
    tfcmt_stub = bin_dir / "tfcmt"
    tfcmt_stub.write_text(
        f"""#!/usr/bin/env python3
import subprocess, sys
from pathlib import Path

args = sys.argv[1:]
Path({str(tfcmt_log)!r}).write_text(" ".join(args) + "\\n", encoding="utf-8")
if "--" in args:
    cmd = args[args.index("--") + 1:]
    proc = subprocess.run(cmd, capture_output=True, text=True)
    # Mirror real tfcmt: echoes wrapped command stdout to stdout.
    sys.stdout.write(proc.stdout)
    sys.exit(proc.returncode)
sys.exit(0)
""",
        encoding="utf-8",
    )
    tfcmt_stub.chmod(0o755)

    env = dict(os.environ)
    env["PATH"] = f"{bin_dir}:{env['PATH']}"
    env.pop("AWS_SECRET_ACCESS_KEY", None)
    env["STATE_ENCRYPTION_KEY"] = "s" * 32
    env["GITHUB_TOKEN"] = "ghp_dummy"
    env["TFCMT_REPO_OWNER"] = "wangzitian0"
    env["TFCMT_REPO_NAME"] = "infra3"
    env["TFCMT_PR_NUMBER"] = "133"

    wrapper = ROOT / ".github" / "actions" / "iac" / "run_iac_stack.sh"
    res = subprocess.run(
        ["bash", str(wrapper), "pr-plan", "stacks/15-secrets/prod"],
        env=env,
        capture_output=True,
        text=True,
    )
    assert res.returncode == 0, res.stdout + res.stderr
    assert "-lock=false" in log_file.read_text(encoding="utf-8")
    assert secret_val not in res.stdout + res.stderr
    recorded_tfcmt = tfcmt_log.read_text(encoding="utf-8")
    assert "-var target:stacks/15-secrets/prod" in recorded_tfcmt
    assert "-var formal_status:PASS" in recorded_tfcmt
    assert "-var destroy_targets:none" in recorded_tfcmt
    assert "plan --patch --disable-label --" in recorded_tfcmt

    # Formal plan check failure exits non-zero and posts a sanitized :x: comment.
    bad_plan = {
        "resource_changes": [
            {
                "address": "vault_mount.kv",
                "mode": "managed",
                "type": "vault_mount",
                "name": "kv",
                "change": {"actions": ["delete"], "before": {}, "after": None},
            }
        ]
    }
    state_file.write_text(json.dumps({"plan": bad_plan}), encoding="utf-8")
    tfcmt_log.write_text("", encoding="utf-8")
    bad_res = subprocess.run(
        ["bash", str(wrapper), "pr-plan", "stacks/15-secrets/prod"],
        env=env,
        capture_output=True,
        text=True,
    )
    assert bad_res.returncode != 0
    bad_tfcmt = tfcmt_log.read_text(encoding="utf-8")
    assert "-var formal_status:FAIL" in bad_tfcmt
    assert "-var destroy_targets:vault_mount.kv" in bad_tfcmt


def test_tfcmt_merge_to_apply_contracts() -> None:
    tfcmt_path = ROOT / ".github" / "actions" / "iac" / "tfcmt.yaml"
    assert tfcmt_path.is_file()
    assert not (ROOT / ".github" / "tfcmt.yaml").exists()
    tfcmt_cfg = tfcmt_path.read_text(encoding="utf-8")
    assert "when_parse_error:" in tfcmt_cfg
    assert "when_plan_error:" in tfcmt_cfg
    for forbidden in (
        "CombinedOutput",
        "ChangeOutsideTerraform",
        ".Stdout",
        ".Stderr",
        ".ErrorMessages",
    ):
        assert forbidden not in tfcmt_cfg
    assert "if and (eq .ExitCode 0) .Result" in tfcmt_cfg

    plat_tf = (ROOT / "stacks" / "20-platform" / "main.tf").read_text(encoding="utf-8")
    assert 'from = module.platform.dokploy_domain.route["homer:status"]' in plat_tf
    assert 'to   = module.platform.dokploy_domain.route["homer:portal"]' in plat_tf

    iac_wf = (ROOT / ".github" / "workflows" / "iac.yml").read_text(encoding="utf-8")
    iac_doc = yaml.safe_load(iac_wf)
    jobs = iac_doc["jobs"]
    triggers = iac_doc.get("on", iac_doc.get(True))
    assert jobs["plan_production_pr"]["uses"] == "./.github/workflows/iac-plan.yml"
    plan_wf = yaml.safe_load((ROOT / ".github/workflows/iac-plan.yml").read_text(encoding="utf-8"))
    assert plan_wf["jobs"]["plan"]["environment"] == "production-plan"
    assert "github.event.pull_request.user.login == 'wangzitian0'" in iac_wf
    assert (
        "github.event_name == 'push' && needs.validate.outputs.prod_pin_changed == 'true'"
        in iac_wf
    )
    assert "missing required secret ${name} for stacks/10-base" in iac_wf
    assert "Record the applied release train" in iac_wf
    assert "workflow_run" not in triggers
    assert "pull_request_target" not in triggers


@pytest.mark.parametrize("command", ["print-tf-encryption", "plan-summary", "pr-plan", "apply"])
def test_wrapper_requires_its_own_state_encryption_key_and_never_falls_back(
    tmp_path: Path, command: str
) -> None:
    """A strong R2 key must not stand in for a missing STATE_ENCRYPTION_KEY (see #174)."""
    wrapper = ROOT / ".github" / "actions" / "iac" / "run_iac_stack.sh"
    bin_dir, called = tmp_path / "bin", tmp_path / "tofu-was-called"
    bin_dir.mkdir()
    (bin_dir / "tofu").write_text(f"#!/bin/sh\ntouch '{called}'\n", encoding="utf-8")
    (bin_dir / "tofu").chmod(0o755)
    plan = tmp_path / "plan.tfplan"
    plan.write_bytes(b"plan")
    # The runs below do not take every branch of the wrapper, so its text is checked too.
    fallback = r"""\$\{STATE_ENCRYPTION_KEY:-["']?\$(?:\{|[_A-Z])"""
    assert not re.search(fallback, wrapper.read_text(encoding="utf-8"))
    args = [command, "stacks/10-base", *([str(plan)] if command == "apply" else [])]
    base = {
        "PATH": f"{bin_dir}:{os.environ['PATH']}",
        "HOME": str(tmp_path),
        "AWS_SECRET_ACCESS_KEY": "r" * 40,
        "EXPECTED_PLAN_SHA256": hashlib.sha256(plan.read_bytes()).hexdigest(),
    }
    for extra in ({}, {"STATE_ENCRYPTION_KEY": "short"}):
        p = subprocess.run(
            ["bash", str(wrapper), *args],
            env={**base, **extra},
            capture_output=True,
            text=True,
            cwd=tmp_path,
        )
        assert p.returncode == 2 and "STATE_ENCRYPTION_KEY" in p.stderr, p.stderr
        assert p.stdout == "" and not called.exists()
