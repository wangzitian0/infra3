---
name: remote-dev
description: Bootstrap, connect to, and verify the ubuntu102 remote development VM for infra3.
---

# remote-dev: operate `ubuntu102`

Use this skill when setting up, connecting to, or verifying the `ubuntu102` remote development host.

## Rules

1. Never enable SSH `ForwardAgent` to `ubuntu102`; operator SSH keys must stay off remote agent sessions.
2. `ubuntu102` tracks `main` (`follow: main`) and carries `keep: true` in `facts.yaml`.
3. `ubuntu102` must not reach `prod00` or prod object storage (`data00:9000`).

## Procedures

1. **Generate local SSH drop-in (laptop):**
   - Internal network (M2-2 and later):
     `python3 -m lib.remote_dev ssh-config --write`
   - Temporary LAN/Tailscale setup (M1-5):
     `python3 -m lib.remote_dev ssh-config --host <TEMP_IP> --user <DEV_USER> --write`
   This writes `~/.config/dev_env/ssh.d/infra3.conf`, included by `dev_env`'s `.ssh/config`.

2. **Bootstrap the remote VM:**
   - Converge OS packages, SSH hardening, and `infra3-ansible-pull.timer` via `hosts/ubuntu102/playbook.yml`.
   - Pipe the agent-vault 1Password service account token from the laptop via `ssh` stdin before cloning private `dev_env` (never paste token values into chat or shell history):
     `ssh ubuntu102 'install -m 700 -d ~/zitian/.ws/secrets && umask 077 && cat > ~/zitian/.ws/secrets/op-service-account.token' < ~/zitian/.ws/secrets/op-service-account.token`
   - Run `bash ~/zitian/infra3/scripts/bootstrap_remote_dev.sh --with-apps` on `ubuntu102`. It clones private `dev_env` via an ephemeral `GIT_ASKPASS` script, runs `init.sh` and `ws-apply`, and then clones app repositories and `dev_env_dev`.

3. **Verify connectivity and isolation:**
   `python3 -m lib.remote_dev probe --ssh-host ubuntu102`
   Confirms required CLI tools are installed and verifies `prod00` SSH and `data00:9000` are blocked.
