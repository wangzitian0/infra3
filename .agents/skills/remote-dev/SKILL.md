---
name: remote-dev
description: Bootstrap, connect to, and verify the ubuntu102 remote development VM for infra3.
---

# remote-dev: operate `ubuntu102`

Use this skill when setting up, connecting to, or verifying the `ubuntu102` remote development host.

## Rules

1. Never put the agent-vault 1Password service account token on `ubuntu102`. It may only get a token limited to a restricted digital-worker vault, which does not exist yet.
2. Never enable SSH `ForwardAgent` to `ubuntu102`; operator SSH keys must stay off remote agent sessions.
3. `ubuntu102` must not reach `prod00` or prod object storage (`data00:9000`).
4. Design v1.3 (Google Drive `Infra3`) makes `ubuntu102` a disposable sandbox built in M2-2. `facts.yaml` still has the v1.2 values (`follow: main`, `keep: true`).

## Procedures

Follow [`RUNBOOK.md`](../../../RUNBOOK.md) section 2. Workspace bootstrap (`scripts/bootstrap_remote_dev.sh`) is on hold until the restricted-vault path exists.

- SSH drop-in (laptop): `python3 -m lib.remote_dev ssh-config --write` writes `~/.config/dev_env/ssh.d/infra3.conf`, included by `dev_env`'s `.ssh/config`. Add `--host <TEMP_IP> --user <DEV_USER>` for a temporary LAN setup.
- Probe: `python3 -m lib.remote_dev probe --ssh-host ubuntu102` checks the CLI tools and the planned `prod00` and `data00` addresses. The isolation checks pass trivially while those VMs do not exist.
