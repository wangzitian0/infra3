---
name: remote-dev
description: Bootstrap, connect to, and verify the ubuntu102 remote development VM for infra3.
---

# remote-dev: operate `ubuntu102`

Use this skill when setting up, connecting to, or verifying the `ubuntu102` remote development host.

## Rules

1. Never put the agent-vault 1Password service account token on `ubuntu102`. It may only get a token limited to the restricted `infra3-bot` (`$OP_VAULT_BOT_NAME`) digital-worker vault.
2. Never enable SSH `ForwardAgent` to `ubuntu102`; operator SSH keys must stay off remote agent sessions.
3. `ubuntu102` must not reach `prod00`, prod object storage (`data00:9000`), or OpenBao (`dokploy00:8200`).
4. `ubuntu102` is a disposable `bot_os` sandbox (`keep: false`, `follow: main`, `6 GB` RAM + `4 GB` Swap, `40 GiB` disk) backed by an LVM-thin `clean-base` snapshot in M2-2.

## Procedures

Follow [`RUNBOOK.md`](../../../RUNBOOK.md) section 2. Run `bash scripts/bootstrap_bot_os.sh` inside `ubuntu102` after injecting `~/.config/bot_os/bot.env` (`OP_VAULT_BOT_NAME`) and `~/.config/bot_os/op-service-account.token` (fail-closed single-vault check).

- SSH drop-in (laptop): `python3 -m lib.remote_dev ssh-config --write` writes `~/.ssh/config.d/infra3.conf`, which the shared SSH config of `cornerstone` reads; without it, add `Include ~/.ssh/config.d/*.conf` at the top of `~/.ssh/config`. Add `--host <TEMP_IP> --user <DEV_USER>` for a temporary LAN setup.
- Probe: `python3 -m lib.remote_dev probe --ssh-host ubuntu102` checks the CLI tools and all four forbidden `R-011` targets (`prod00:22`, `data00:9000`, `dokploy00:8200`, and `dokploy00:3000`). The isolation checks pass trivially while those VMs do not exist.
