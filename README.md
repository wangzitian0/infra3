# infra3

Declarative home-centric infrastructure, SSOT naming, and remote development harness.

## Layout

| Path | Purpose |
|---|---|
| [`facts.yaml`](facts.yaml) | Single human-edited source of machines, networks, envs, shared services, apps, and flows |
| [`lib/names.py`](lib/names.py) | Bidirectional coordinate/name codec generating `names.json` |
| [`names.json`](names.json) | Generated forward and reverse name lookup tables (`DO NOT EDIT`) |
| [`production.json`](production.json) | Single `train-X.Y.Z` production release pin for `iac` (compose, modules, and host OS config) and app `vX.Y.Z` image digests |
| [`lib/validate.py`](lib/validate.py) | Fail-closed checks for capacity, isolation, public-repo hygiene, and skill mirrors |
| [`lib/remote_dev.py`](lib/remote_dev.py) | SSH config generator and non-mutating probe for `ubuntu102` |
| [`hosts/`](hosts/README.md) | Version-pinned `ansible-pull` playbooks (including `ubuntu102` `bot_os` sandbox) |
| [`scripts/`](scripts/ansible_pull_run.sh) | `ansible-pull` wrapper and legacy `ubuntu102` bootstrap helper |
| [`stacks/`](stacks/README.md) | OpenTofu stack boundaries and Cloudflare R2 backend template |
| [`modules/stack/`](modules/stack/README.md) | Single Dokploy provider module contract |
| [`services/`](services/README.md) | Service compose directories |
| [`RUNBOOK.md`](RUNBOOK.md) | Numbered non-rescue manual procedures |

## Quick local verification

```bash
uv run --extra dev ruff check .
uv run --extra dev python -m lib.names --check
uv run --extra dev python -m lib.validate
bash -n scripts/*.sh
uv run --extra dev pytest -q
```

## Public-repository boundary

This repository is public (Apache-2.0). Never commit secrets, `.tfstate`, private emails, VPS public IPs, or L1 rescue domains and procedures. See [`AGENTS.md`](AGENTS.md) for full invariants and production boundaries.
