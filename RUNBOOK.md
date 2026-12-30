# Infra3 Runbook (Non-Rescue Procedures)

> L1 rescue domains, credentials, and rescue procedures are intentionally excluded from this public repository and stored in 1Password.
> Record every manual L0/L1 host, BIOS, router, rescue-surface, or drill operation outside IaC in the private Google Drive L0/L1 field operations log (`$GDRIVE_OPS_LOG_DOC`) with timestamp, change summary, and verification output; never include secrets or rescue domains.

## 1. GitHub repository locks (V-M2-01)

1. Enable collaborator-only pull requests in GitHub repository settings (Lock 1).
2. Set GitHub Actions fork approval to require approval for all outside collaborators (Lock 2).
3. Protect `main` via ruleset: require pull requests, linear history, `ci` status check, Code Owner review (with Repository admin bypass), and auto-delete merged head branches (Lock 3).
4. Enforce 12-path `.github/CODEOWNERS` (`/.github/CODEOWNERS`, `/.github/actions/`, `/.github/workflows/`, `/formal/__init__.py`, `/formal/engine/`, `/formal/intent/`, `/formal/pinned/`, `/lib/__init__.py`, `/production.json`, `/pyproject.toml`, `/scripts/ansible_pull_run.sh`, `/stacks/00-foundation/`) and GitHub `production` environment restricted to `main` (single-approval Merge-to-Apply, Lock 4).

In-home `runner00` is retired (`R-007`); CI and deployments use GitHub-hosted runners with Cloudflare Access service tokens.

## 2. Digital-worker sandbox (`ubuntu102`)

> `ubuntu102` is a disposable `bot_os` sandbox (`keep: false`, `follow: main`, `6 GB` RAM + `4 GB` Swap, `40 GiB` disk), built in M2-2 with an LVM-thin `clean-base` snapshot. `ops00` (8 vCPU, 16 GB, 256 GiB disk, pool-external) is the L2 operator workstation; its setup steps stay in 1Password.

> **Never put the agent-vault 1Password service account token on `ubuntu102`**, or copy it from a workstation to any VM of this repository. `ubuntu102` may only hold the token scoped to the restricted `infra3-bot` (`$OP_VAULT_BOT_NAME`) vault.

`hosts/ubuntu102/playbook.yml` converges the `bot_os` sandbox packages (4 GiB swap, unconditional Tailscale purge, rootless Podman, headless browser/Xvfb dependencies, CLI tools, and SSH hardening), and `scripts/bootstrap_bot_os.sh` performs user-level setup and fail-closed single-vault token verification:

1. A fresh Ubuntu 24.04 VM has neither `ansible-pull` nor your SSH key. When you create the VM, make `zitian` its user with passwordless `sudo` and inject the operator public key for that user (the playbook turns password SSH off and installs no key), then install the tools:
   ```bash
   sudo apt-get -o DPkg::Lock::Timeout=300 update && sudo apt-get -o DPkg::Lock::Timeout=300 install -y ansible git
   ```
2. Converge host packages and SSH hardening:
   ```bash
   ansible-pull --full --clean -U https://github.com/wangzitian0/infra3.git -C main -i localhost, hosts/ubuntu102/playbook.yml
   ```
3. Generate the local SSH drop-in:
   ```bash
   python3 -m lib.remote_dev ssh-config --host <TEMP_IP> --user zitian --write
   ```

`python3 -m lib.remote_dev probe` checks the CLI tools and all four forbidden `R-011` targets (`prod00:22`, `data00:9000`, `dokploy00:8200`, and `dokploy00:3000`); its isolation checks pass trivially until those VMs exist. Run `bash scripts/bootstrap_bot_os.sh` as `zitian` after injecting `~/.config/bot_os/bot.env` (`OP_VAULT_BOT_NAME=...`) and `~/.config/bot_os/op-service-account.token`; the script deletes the token and exits non-zero if the token sees anything other than that single vault.

## 3. Bootstrap credential injection and cold rebuild (M2-10, #298)

When rebuilding stateless VMs or recovering from cold storage, inject only machine-identity bootstrap credentials from 1Password into the target host (root-readable `0600`):

1. `gateway00`: Tunnel credentials and WireGuard private key (when enabled). Join Tailscale with `tailscale up --advertise-tags=tag:gateway --advertise-routes=10.73.1.0/24 --accept-dns=false --accept-routes=false` and pin auto-update off with `tailscale set --auto-update=false` (avoids Split-DNS loops, enforces tag ACLs, and satisfies `R-004` cl.3), and ensure `production.json` `.iac` points to a commit containing the converged `hosts/gateway00/playbook.yml` before relying on the 15-minute `infra3-ansible-pull.timer`.
2. `dokploy00`: `infra3-prod` 1Password service account token (`/etc/openbao/op-service-account.token`) for automated OpenBao unseal retries (no Connect Server, `R-014`).
3. `ubuntu102`: service account token limited to the restricted `infra3-bot` (`$OP_VAULT_BOT_NAME`) vault (never the agent-vault token), and its fixed SSH host key.

### 3.1 `dokploy00` 3-phase cold rebuild (`#298`)

Run `scripts/rebuild_dokploy00.sh` from `ops00` (start with `--dry-run` to inspect the ordered plan). Flags: `--snapshot-id <id|latest>`, `--compromised-ai` (adds `generate-root` and `rekey` rotation), and `--recreate-vm <vmid>`.

1. **Foundation & state:** Restore `.tfstate` from `OWNER:<owner_r2_bucket>/tfstate/` (falling back to the Google Drive cold package); if recreating the VM, clear PVE protection (`qm set <vmid> --protection 0 && qm destroy <vmid>`), apply `stacks/00-foundation`, set `qm set <vmid> --startup order=2,up=30`, and seed `/etc/openbao/op-service-account.token` (`0600`).
2. **4-step OpenBao Raft restore:** Pull the `openbao/` snapshot (`--snapshot-id` or latest) from `OWNER:` first (Drive package fallback) and decrypt locally with `age -d` using the offline identity. Stop and mask `infra3-openbao-unseal.service`, perform a throwaway 1-share `bao operator init` + unseal, run `bao operator raft snapshot restore -force`, and restart `openbao`; discard throwaway credentials, unmask and start `infra3-openbao-unseal.service`, and verify `sealed=false` (with `--compromised-ai`, run `generate-root` and `rekey`).
3. **Control-plane reconciliation:** Rotate `DOKPLOY_API_KEY` in the `production`, `production-plan`, and `staging` GitHub environments, run `stacks/15-secrets/prod` sync, push the new `dokploy_deploy.pub` and remove stale `/etc/dokploy/compose/*` static `container_name` shells on surviving `stacks/10-base/nodes` workers without touching `/srv`, then run the 2-step `confirm_destroy_targets` reconciliation.

## 4. Host files for backups

### 4.1 Interim restic timers (`#240`)

The `#240` `infra3-backup-verify.{service,timer}` units remain active on `prod00`, `data00`, `dokploy00`, and `ubuntu100` until the first `#361` pull-based package restore passes. Create this file by hand **before** a release first brings the timers to the host. Owner `root`, mode `0600`, values from 1Password. Without it the service fails.

`/etc/infra3/backup.env` on `prod00`, `data00`, `dokploy00` (and `ubuntu100`):

| Key | Value |
|---|---|
| `BACKUP_PASSPHRASE` | restic password, a different one per environment |
| `BACKUP_DEST`, `BACKUP_REQUIRE_MOUNTPOINT` | `/srv/backups`, and `0` while that path is not a separate disk |
| `BACKUP_DATA_DIR`, `BACKUP_PG_*`, `BACKUP_REDIS_CONTAINER`, `BACKUP_OPENBAO_DATA_DIR`, `BACKUP_S3_SOURCE` | what this host stores (`BACKUP_OPENBAO_DATA_DIR` streams PebbleDB directly excluding only its `LOCK`; prefer `BACKUP_DATA_DIR=/srv/rustfs` for client-side `restic` encryption, while `BACKUP_S3_SOURCE` in direct mode syncs via `rclone` with `--backup-dir` and requires `rclone crypt` remotes for E2E encryption) |
| `BACKUP_DIRECT_OFFSITE`, `BACKUP_METADATA_ONLY_RESTORE`, `BACKUP_CHECK_SUBSET` | set `1` / `1` / `10%` on large hosts (`data00`) to stream `restic` directly to `rclone:` remotes without a local `restic-repo` copy or full `/tmp` restore |
| `BACKUP_R2_DEST`, `BACKUP_DRIVE_DEST` | rclone targets. Both are mandatory on the three production hosts (R2 is append-only; no `forget`/`prune`) |
| `RCLONE_CONFIG_*` | credentials of the two rclone remotes |

Alerts are delivered centrally by the `alert-bridge` sidecar inside `services/otlp/compose.yaml` on `data00` using OpenBao `tmpfs` secrets (no plaintext `/etc/infra3/alert.env` on hosts).

Check: `systemctl start infra3-backup-verify` succeeds, and `/var/lib/infra3/backup-status.json` holds the current time.

### 4.2 Pull-based ciphertext exports (`#361`, `#363`)

`prod00` and `data00` expose a hardened pull-only SSH export surface via the dedicated `infra3-export` system user (not a member of `docker`). `/etc/ssh/sshd_config.d/60-infra3-export.conf` enforces `ForceCommand /usr/bin/sudo -n /usr/local/sbin/infra3-stream-export` with `PermitTTY no`, `AllowTcpForwarding no`, `AllowAgentForwarding no`, `X11Forwarding no`, and `PermitTunnel no`. `/etc/sudoers.d/infra3-export` permits only `/usr/local/sbin/infra3-stream-export ""` (zero CLI arguments) and keeps `SSH_ORIGINAL_COMMAND` solely so the script rejects any non-empty value other than `"export"` with exit code `2` and zero stdout bytes.

Provision these files per source host from 1Password:

- `/etc/ssh/authorized_keys.d/infra3-export` (`root:infra3-export`, `0640`): puller SSH public key only.
- `/etc/infra3/export.env` (`root:root`, `0600`):
  - `BACKUP_AGE_PUBKEY`: public `age1...` recipient key only. Storing `AGE-SECRET-KEY` in the config file or environment fails closed immediately.
  - On `data00` only: `EXPORT_S3_ENDPOINT` (default `http://127.0.0.1:9000`), `RUSTFS_EXPORT_READONLY_AK`, and `RUSTFS_EXPORT_READONLY_SK` (read-only RustFS user; optional `RUSTFS_EXPORT_BOOTSTRAP=1`, `RUSTFS_ADMIN_AK`, and `RUSTFS_ADMIN_SK` trigger idempotent `mc` user/policy setup when `mc` is installed).
- `/var/lib/infra3/export-last-counts.json` (managed automatically): monotonic row/object count state; a previously non-empty database or bucket dropping to zero fails closed with zero stdout bytes.

On `prod00`, `infra3-stream-export` discovers running Postgres and Redis containers, runs an ephemeral `512 MiB` Postgres restore row-count match check, writes `manifest.json`, and streams `tar | zstd -q -c | age -r "$BACKUP_AGE_PUBKEY"` strictly to stdout. On `data00`, it verifies `/srv/rustfs` is mounted, lists and copies all RustFS buckets with `rclone`, records `rebuildable_excluded` in `manifest.json`, and fails closed on any unlisted running DB/store container (`#282`).

Rebuildability exclusion (`#363`): `op-postgres` (deployed as `analytics-postgres` on `data00`) is declared rebuildable and excluded from backups because it holds only OpenPanel 15d analytics metadata cache. `stacks/20-platform` re-converges OpenPanel cleanly on cold rebuild.

Check: on the puller host, `ssh infra3-export@<host> id` exits `2` with `0` stdout bytes, and `ssh infra3-export@<host> export` streams a non-empty `age`-encrypted archive whose decrypted `manifest.json` matches the expected host and stores.

## 5. Rebuild from zero order

1. Install PVE host and configure L1 rescue access (1Password runbook).
2. Apply `stacks/00-foundation` from `ops00`.
3. Bring up `dokploy00` using Section 3.1 (`scripts/rebuild_dokploy00.sh`) and verify OpenBao reports `sealed=false` via `op read` retries.
4. Apply `stacks/10-base`, `15-secrets`, `20-platform`, and `30-apps` via GitHub-hosted CI with Cloudflare Access service tokens (after verifying Section 1 locks).
5. Rebuild `data00` (4 steps):
   1. Recreate the disposable OS boot disk only (keep the separate `300 GiB` `scsi1` XFS data disk untouched).
   2. Re-attach the intact `300 GiB` `scsi1` XFS disk at `/srv/rustfs`, or if that disk is lost, restore objects into a new empty directory with `scripts/storage_backup.py restore --package <path>|--ssh-src <spec> --date <YYYY-MM-DD|latest> --identity <keyfile> --target-dir <new_empty_dir> --report <json_path>` and verify the data-free SHA-256 report before loading.
   3. Converge the `data00` host playbook and `stacks/30-apps/production` RustFS stack (`create_host_path=false` mount guard enforced).
   4. Verify RustFS listens strictly on `127.0.0.1`/private network, `/minio/health/live` returns `200`, and bucket versioning/lock policies pass.
6. Restore latest verified `prod00` backups from the storage machine / R2 / Google Drive using `scripts/storage_backup.py restore` and verify row counts and checksums.
7. Cut over public domains via `stacks/10-base`.

> Live `V-M2-10` cold-rebuild drill evidence remains pending until executed end-to-end against real infrastructure.

## 6. Release acceptance

After a staging apply and after a production release, `iac.yml` drives the To Do app through its public link and reads its telemetry (`.github/actions/accept/`). Production runs the code of the commit that `production.json` pins with the journey inside the image that it names, and only reads.

It needs, per environment:

- A read-only monitoring API key in OpenBao at `kv/ci/<environment>/monitoring`, field `signoz_api_key`. The environment's 1Password vault holds the source copy.
- For staging, `VAULT_ROLE_ID` and `VAULT_SECRET_ID` of the non-production AppRole in the GitHub `staging` environment. Production uses `OPENBAO_TOKEN`.

A rebuilt monitoring store holds no API key: an administrator signs in once and creates them.
