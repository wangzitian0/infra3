"""Regression tests for #338: R-011 rejects prod Dokploy staging admission or missing probe."""

from __future__ import annotations

import shutil
from pathlib import Path

from formal.engine import load_laws, load_priors
from formal.engine.paths import load_facts
from formal.model.extractors.prod_dokploy_isolation import extract_prod_dokploy_refusal_errors
from formal.model.ir import build_repo_ir

ROOT = Path(__file__).resolve().parents[1]


def _copy_repo_inputs(dst: Path) -> None:
    shutil.copytree(ROOT / "stacks" / "00-foundation", dst / "stacks" / "00-foundation")
    wf_dst = dst / ".github" / "workflows"
    wf_dst.mkdir(parents=True)
    shutil.copy2(ROOT / ".github" / "workflows" / "iac.yml", wf_dst / "iac.yml")


def test_issue338_main_passes_prod_dokploy_isolation() -> None:
    assert extract_prod_dokploy_refusal_errors(ROOT) == []


def test_issue338_allow_ci_staging_true_on_dokploy_prod_fails_r011_check(tmp_path: Path) -> None:
    case = tmp_path / "case_true"
    _copy_repo_inputs(case)
    locals_tf = case / "stacks" / "00-foundation" / "locals.tf"
    txt = locals_tf.read_text(encoding="utf-8")
    target = (
        '    dokploy_prod = {\n'
        '      name                = "Infra3 Dokploy Production"\n'
        '      hostname            = "dokploy.${local.domain}"\n'
        '      alias_hostname      = "dokploy.${local.domain_alias}"\n'
        '      type                = "self_hosted"\n'
        '      allow_ci_staging    = false'
    )
    assert target in txt
    locals_tf.write_text(
        txt.replace(target, target.replace("= false", "= true"), 1), encoding="utf-8"
    )
    errs = extract_prod_dokploy_refusal_errors(case)
    assert any("dokploy_prod" in e and "allow_ci_staging_not_false" in e for e in errs), errs
    ir = build_repo_ir(load_facts(), load_priors(), load_laws(), root=case)
    assert any(
        "dokploy_prod" in e and "allow_ci_staging_not_false" in e
        for e in ir.extraction_errors.get(("R-011", "V-M2-01"), [])
    ), ir.extraction_errors


def test_issue338_removing_refusal_probe_or_prod_host_fails(tmp_path: Path) -> None:
    # Case A: delete the entire refusal step.
    case_a = tmp_path / "case_a"
    _copy_repo_inputs(case_a)
    wf_a = case_a / ".github" / "workflows" / "iac.yml"
    txt_a = wf_a.read_text(encoding="utf-8")
    step_name = "      - name: Verify Cloudflare Access rejects staging token on prod Dokploy\n"
    assert step_name in txt_a
    wf_a.write_text(
        txt_a.replace(step_name, "      - name: Removed\n        if: false\n", 1),
        encoding="utf-8",
    )
    errs_a = extract_prod_dokploy_refusal_errors(case_a)
    assert any("missing_prod_dokploy_refusal_probe" in e for e in errs_a)

    # Case B: remove production web host dokploy.${domain} from the loop.
    case_b = tmp_path / "case_b"
    _copy_repo_inputs(case_b)
    wf_b = case_b / ".github" / "workflows" / "iac.yml"
    txt_b = wf_b.read_text(encoding="utf-8")
    needle = 'for host in "dokploy.${domain}" "dokploy-tcp.${domain}"; do'
    assert needle in txt_b
    wf_b.write_text(
        txt_b.replace(needle, 'for host in "dokploy-tcp.${domain}"; do', 1),
        encoding="utf-8",
    )
    errs_b = extract_prod_dokploy_refusal_errors(case_b)
    assert any("missing_prod_dokploy_refusal_probe" in e for e in errs_b)


def test_issue338_accepts_post_289_key_scope_refusal_probe(tmp_path: Path) -> None:
    case = tmp_path / "post_289"
    _copy_repo_inputs(case)
    wf = case / ".github" / "workflows" / "iac.yml"
    txt = wf.read_text(encoding="utf-8")
    old_block_start = "      - name: Verify Cloudflare Access rejects staging token on prod Dokploy"
    old_block_end = "      - name: Install verified cloudflared CLI for staging Dokploy TCP access"
    start_idx = txt.index(old_block_start)
    end_idx = txt.index(old_block_end)
    replacement = (
        "      - name: Verify staging Dokploy key cannot mutate production\n"
        "        run: |\n"
        "          set -euo pipefail\n"
        '          code="$(curl -s -o /dev/null -w "%{http_code}" '
        '-H "x-api-key: ${DOKPLOY_API_KEY}" '
        '"https://dokploy.${domain}/api/environment.one?name=production")"\n'
        '          case "$code" in 401|403) ;; *) exit 1 ;; esac\n\n'
    )
    wf.write_text(txt[:start_idx] + replacement + txt[end_idx:], encoding="utf-8")
    assert extract_prod_dokploy_refusal_errors(case) == []
