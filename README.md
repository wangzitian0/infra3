# infra3

Declarative home-centric infrastructure, SSOT naming, formal legislative checks, and remote development harness.

## Layout

| Path | Purpose |
|---|---|
| [`facts.yaml`](facts.yaml) | Single human-edited source of machines, networks, envs, shared services, apps, and flows |
| [`laws/`](laws/confirmed.yaml) | Ratified laws (`confirmed.yaml`), proposal inbox (`proposals.yaml`), and ratchet state (`ratchet.yaml`) |
| [`docs/wiki/Requirements.md`](docs/wiki/Requirements.md) | Generated formal requirements matrix (`DO NOT EDIT`) |
| [`lib/ssot.py`](lib/ssot.py) | Locked single accessor layer and loaders over `facts.yaml` |
| [`lib/names.py`](lib/names.py) | Bidirectional coordinate/name codec generating `names.json` |
| [`names.json`](names.json) | Generated forward and reverse name lookup tables (`DO NOT EDIT`) |
| [`production.json`](production.json) | Single `train-X.Y.Z` production release pin for the 40-char `.iac` SHA and app `vX.Y.Z` `sha256:` image digests |
| [`lib/hygiene.py`](lib/hygiene.py) | Public-repo hygiene (`<= 5%` CJK), workflow (`zizmor`), skill mirrors, and `<= 600`-line source checks |
| [`lib/formal/`](lib/formal/__init__.py) | 4-stage formal compilation engine (Stage 1 `RepoIR`, Stage 2 Z3 axioms/specs/prover/verifier/certificates) |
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
.venv/bin/ruff check .
.venv/bin/python -m lib.hygiene
.venv/bin/python -m lib.names --check
.venv/bin/python -m lib.formal --check-wiki
.venv/bin/python -m lib.formal check
bash -n scripts/*.sh
shellcheck scripts/*.sh
.venv/bin/pytest -q
```

## Public-repository boundary

This repository is public (Apache-2.0). Never commit secrets, `.tfstate`, private emails, VPS public IPs, or L1 rescue domains and procedures. See [`AGENTS.md`](AGENTS.md) for full invariants and production boundaries.
