# Infra3 Runbook (Non-Rescue Procedures)

> L1 rescue domains, credentials, and rescue procedures are intentionally excluded from this public repository and stored in 1Password.
> Record every manual L0/L1 host, BIOS, router, rescue-surface, or drill operation outside IaC in the Google Drive `Infra3 / 10 装机与现场记录` operations log (with timestamp, change summary, and verification output; never include secrets or rescue domains).

## 1. GitHub repository locks (before registering `runner00`, M2-1)

1. Enable collaborator-only pull requests in GitHub repository settings (Lock 1).
2. Set GitHub Actions fork approval to require approval for all outside collaborators (Lock 2).
3. Protect `main`: require pull requests, block force pushes, and enforce the `ci` status check.
4. Install `scripts/runner_job_started_hook.sh` on `runner00` and set `ACTIONS_RUNNER_HOOK_JOB_STARTED` before registering the runner (Lock 3).

## 2. Remote development VM (`ubuntu102`)

1. **M1-5 (temporary LAN bootstrap):** Create an Ubuntu 24.04 VM attached to `vmbr0` temporarily and generate the local SSH drop-in:
   ```bash
   python3 -m lib.remote_dev ssh-config --host <TEMP_IP> --user zitian --write
   ```
2. **Converge host packages and SSH hardening:**
   ```bash
   ansible-pull --full --clean -U https://github.com/wangzitian0/infra3.git -C main -i localhost, hosts/ubuntu102/playbook.yml
   ```
3. **Pipe agent-vault 1Password token (from trusted laptop, never paste into chat or history):**
   ```bash
   ssh ubuntu102 'install -m 700 -d ~/zitian/.ws/secrets && umask 077 && cat > ~/zitian/.ws/secrets/op-service-account.token' < ~/zitian/.ws/secrets/op-service-account.token
   ```
4. **Bootstrap user workspace (`dev_env` + `infra3` + apps):**
   ```bash
   bash ~/zitian/infra3/scripts/bootstrap_remote_dev.sh --with-apps
   ```
   The script clones private `dev_env` with an ephemeral `GIT_ASKPASS` script backed by `op read`, runs `init.sh` and `ws-apply`, and then clones app repositories and `dev_env_dev`.
5. **M2-2 (cutover behind `gateway00`):** Move `ubuntu102` to `vmbr1` (`10.73.1.102`), remove its temporary Tailscale client (`-e remove_temporary_tailscale=true`), update the local SSH drop-in (`python3 -m lib.remote_dev ssh-config --write`), and run `python3 -m lib.remote_dev probe`.

## 3. Bootstrap credential injection on rebuild (M2-10)

When rebuilding stateless VMs or recovering from cold storage, inject only machine-identity bootstrap credentials from 1Password into the target host (root-readable `0600`):

1. `gateway00`: Tunnel credentials and WireGuard private key.
2. `dokploy00`: 1Password Connect credentials file and service token.
3. `runner00`: Connect read token for OpenTofu plans and GitHub runner registration token.
4. `ubuntu102`: Workspace 1Password service account token (agent vault only).

## 4. Rebuild from zero order

1. Install PVE host and configure L1 rescue access (1Password runbook).
2. Apply `stacks/00-foundation` from an operator laptop.
3. Bring up `dokploy00` and unseal OpenBao.
4. Register `runner00` (after verifying Section 1 locks) and apply remaining stacks via CI.
5. Restore latest verified service backups from Google Drive and verify row counts/checksums.
6. Cut over public domains via `stacks/10-base`.
