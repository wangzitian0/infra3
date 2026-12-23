# Infra3 Runbook (Non-Rescue Procedures)

> L1 rescue domains, credentials, and rescue procedures are intentionally excluded from this public repository and stored in 1Password.
> Record every manual L0/L1 host, BIOS, router, rescue-surface, or drill operation outside IaC in the Google Drive `Infra3 / 10 装机与现场记录` operations log (with timestamp, change summary, and verification output; never include secrets or rescue domains).

## 1. GitHub repository locks (before registering `runner00`, M2-1)

1. Enable collaborator-only pull requests in GitHub repository settings (Lock 1).
2. Set GitHub Actions fork approval to require approval for all outside collaborators (Lock 2).
3. Protect `main`: require pull requests, block force pushes, and enforce the `ci` status check.
4. Install `scripts/runner_job_started_hook.sh` on `runner00` and set `ACTIONS_RUNNER_HOOK_JOB_STARTED` before registering the runner (Lock 3).

## 2. Remote development VM (`ubuntu102`)

> **Do not create `ubuntu102` from this section yet.** Design v1.3 (Google Drive `Infra3`) makes it a disposable digital-worker sandbox, built in M2-2, and M1-5 now builds the operator desktop `ops00` outside the `infra3` pool. `facts.yaml`, `hosts/ubuntu102/playbook.yml`, `lib/validate.py`, and `scripts/bootstrap_remote_dev.sh` still implement the v1.2 long-lived dev VM. `ops00` has no procedure here: its steps stay in 1Password.

> **Never put the agent-vault 1Password service account token on `ubuntu102`**, or copy it from the laptop to any VM of this repository. That token reaches every item in the agent vault. `ubuntu102` may only get a token limited to a restricted digital-worker vault. That vault and its bootstrap path do not exist yet.

The v1.2 host converge stays usable to test the playbook:

1. A fresh Ubuntu 24.04 VM has neither `ansible-pull` nor your SSH key. When you create the VM, make `zitian` its user with passwordless `sudo` and inject the operator public key for that user (the playbook turns password SSH off and installs no key), then install the tools:
   ```bash
   sudo apt-get update && sudo apt-get install -y ansible git
   ```
2. Converge host packages and SSH hardening:
   ```bash
   ansible-pull --full --clean -U https://github.com/wangzitian0/infra3.git -C main -i localhost, hosts/ubuntu102/playbook.yml
   ```
3. Generate the local SSH drop-in:
   ```bash
   python3 -m lib.remote_dev ssh-config --host <TEMP_IP> --user zitian --write
   ```

Workspace bootstrap (`scripts/bootstrap_remote_dev.sh`) is on hold: it needs the agent-vault token. `python3 -m lib.remote_dev probe` checks the CLI tools and the planned `prod00` and `data00` addresses; its isolation checks pass trivially until those VMs exist.

## 3. Bootstrap credential injection on rebuild (M2-10)

When rebuilding stateless VMs or recovering from cold storage, inject only machine-identity bootstrap credentials from 1Password into the target host (root-readable `0600`):

1. `gateway00`: Tunnel credentials and WireGuard private key.
2. `dokploy00`: 1Password Connect credentials file and service token.
3. `runner00`: Connect read token for OpenTofu plans and GitHub runner registration token.
4. `ubuntu102`: a service account token limited to the restricted digital-worker vault (never the agent-vault token), and its fixed SSH host key.

## 4. Rebuild from zero order

1. Install PVE host and configure L1 rescue access (1Password runbook).
2. Apply `stacks/00-foundation` from `ops00` (design v1.3).
3. Bring up `dokploy00` and unseal OpenBao.
4. Register `runner00` (after verifying Section 1 locks) and apply remaining stacks via CI.
5. Restore latest verified service backups from Google Drive and verify row counts/checksums.
6. Cut over public domains via `stacks/10-base`.
