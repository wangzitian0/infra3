# infra3

Declarative home-centric infrastructure, SSOT naming, formal legislative checks, and remote development harness.

## Layout

| Path | Purpose |
|---|---|
| [`facts.yaml`](facts.yaml) | Single human-edited source of machines, networks, envs, shared services, apps, and flows |
| [`formal/intent/`](formal/intent/confirmed.yaml) | Owner-locked intent, what the owner reads: ratified laws (`confirmed.yaml`) and milestones (`milestones.yaml`) |
| [`formal/pinned/`](formal/pinned/ratchet.yaml) | Owner-locked pinned data: modules (`modules.yaml`), clause pins (`ratchet.yaml`, `ratchet/`), env contract and SDK pin, and dated live readings (`live_facts.json`, `live_env_keys.json`) |
| [`docs/wiki/Proof.md`](docs/wiki/Proof.md) | Generated proof board, one page for each requirement under `docs/wiki/proof/` (`DO NOT EDIT`) |
| [`docs/wiki/Requirements.md`](docs/wiki/Requirements.md) | Generated requirements matrix of the older model, one page for each requirement under `docs/wiki/requirements/` (`DO NOT EDIT`) |
| [`formal/engine/`](formal/engine/__init__.py) | Owner-locked verification engine: canonical paths, Z3 prover/verifier/plan gate, clause-pin & entailment checks, and live-facts loader |
| [`formal/model/`](formal/model/__init__.py) | Unlocked domain model: `World`, causal `axioms.py`, Z3 `specs/`, Stage 1 declarative `extractors/` & `plan_verify.py`, black-box `probes/`, and `proposals.yaml` (see [`.agents/skills/infra3-formal/SKILL.md`](.agents/skills/infra3-formal/SKILL.md)) |
| [`lib/hygiene.py`](lib/hygiene.py) | Owner-locked Stage 0 hygiene guard of this public repository (`gitleaks`, IP/CJK `<= 5%`, `yamllint`/`actionlint`/`zizmor`, harness symlinks, host playbooks) |
| [`lib/pinned/`](lib/pinned/priors.yaml) | Owner-locked pinned data; `priors.yaml` holds the empirical priors: vendor caps, outage rates and measured baselines with their sources |
| [`lib/ssot.py`](lib/ssot.py) | Standalone runtime accessor layer and tier/endpoint helpers over `facts.yaml` (stdlib + `yaml` only) |
| [`lib/names.py`](lib/names.py) | Bidirectional coordinate/name codec generating `names.json` |
| [`names.json`](names.json) | Generated forward and reverse name lookup tables (`DO NOT EDIT`) |
| [`production.json`](production.json) | Single `train-X.Y.Z` production release pin for the 40-char `.iac` SHA and app `vX.Y.Z` `sha256:` image digests |
| [`lib/remote_dev.py`](lib/remote_dev.py) | SSH config generator and non-mutating isolation probe for `ubuntu102` |
| [`hosts/`](hosts/README.md) | Version-pinned `ansible-pull` playbooks (including `ubuntu102` `bot_os` sandbox) |
| [`scripts/ansible_pull_run.sh`](scripts/ansible_pull_run.sh) | Fail-closed `ansible-pull` wrapper resolving `facts.yaml` from the pinned `.iac` commit |
| [`stacks/`](stacks/README.md) | OpenTofu stack boundaries and Cloudflare R2 backend template |
| [`modules/stack/`](modules/stack/README.md) | Single Dokploy provider module contract |
| [`services/`](services/README.md) | Service compose directories |
| [`RUNBOOK.md`](RUNBOOK.md) | Numbered non-rescue manual procedures |

## Quick local verification

```bash
uv venv --python 3.12 .venv
uv pip install --python .venv/bin/python -e ".[dev]"
bash scripts/check.sh  # local CI gate (--pre | --fix | --python-only | --full)
.venv/bin/ruff check .
.venv/bin/python -I lib/hygiene.py
.venv/bin/python -m lib.names --check
.venv/bin/python -m formal.engine check
.venv/bin/python -m formal.engine --check-wiki
bash -n scripts/*.sh
shellcheck scripts/*.sh
.venv/bin/pytest -q -n auto --dist worksteal
```

## Public-repository boundary

This repository is public (Apache-2.0). Never commit secrets, `.tfstate`, private emails, VPS public IPs, or L1 rescue domains and procedures. See [`AGENTS.md`](AGENTS.md) for full invariants and production boundaries.
