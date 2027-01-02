# Infra3 Runbook (Non-Rescue Procedures)

> L1 rescue domains, credentials, and rescue procedures are intentionally excluded from this public repository and stored in 1Password.
> Record every manual L0/L1 host, BIOS, router, rescue-surface, or drill operation outside IaC in the private Google Drive L0/L1 field operations log (`$GDRIVE_OPS_LOG_DOC`) with timestamp, change summary, and verification output; never include secrets or rescue domains.

## 1. GitHub repository locks (V-M2-01)

1. Enable collaborator-only pull requests in GitHub repository settings (Lock 1).
2. Set GitHub Actions fork approval to require approval for all outside collaborators (Lock 2).
3. Protect `main` via ruleset: require pull requests, linear history, `ci` status check, Code Owner review (with Repository admin bypass), and auto-delete merged head branches (Lock 3).
4. Enforce 15-path `.github/CODEOWNERS` (`/.github/CODEOWNERS`, `/.github/actions/`, `/.github/workflows/`, `/formal/__init__.py`, `/formal/engine/`, `/formal/intent/`, `/formal/pinned/`, `/lib/__init__.py`, `/lib/hygiene.py`, `/lib/pinned/`, `/production.json`, `/pyproject.toml`, `/scripts/ansible_pull_run.sh`, `/stacks/00-foundation/`, `/stacks/10-base/`), the GitHub environment `production-cloudflare` with the owner as its only required reviewer and restricted to `main`, and the GitHub `production` environment restricted to `main` (single-approval Merge-to-Apply, Lock 4).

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

## 3. Bootstrap credential injection on rebuild (M2-10)

When rebuilding stateless VMs or recovering from cold storage, inject only machine-identity bootstrap credentials from 1Password into the target host (root-readable `0600`):

1. `gateway00`: Tunnel credentials and WireGuard private key (when enabled). Join Tailscale with `tailscale up --advertise-tags=tag:gateway --advertise-routes=10.73.1.0/24 --accept-dns=false --accept-routes=false` and pin auto-update off with `tailscale set --auto-update=false` (avoids Split-DNS loops, enforces tag ACLs, and satisfies `R-004` cl.3), and ensure `production.json` `.iac` points to a commit containing the converged `hosts/gateway00/playbook.yml` before relying on the 15-minute `infra3-ansible-pull.timer`.
2. `dokploy00`: `infra3-prod` 1Password service account token for automated OpenBao unseal retries (no Connect Server, `R-014`).
3. `ubuntu102`: service account token limited to the restricted `infra3-bot` (`$OP_VAULT_BOT_NAME`) vault (never the agent-vault token), and its fixed SSH host key.

## 4. Host files for backups

### 4.1 OpenBao Raft snapshot timer (`dokploy00`, `#296`)

`dokploy00` runs `infra3-backup-verify.{service,timer}` daily at `01:40 UTC` (plus `infra3-openbao-digest-watch.timer` every 15 minutes) to write encrypted OpenBao Raft snapshots directly to owner R2 via `bao agent -exit-after-auth` and `/usr/local/sbin/infra3-openbao-snapshot run`. It uses scoped AppRole credentials in `/etc/openbao/approle/` with no `/etc/infra3/backup.env`.

The legacy `#240` `restic` timers on `prod00`, `data00`, and `ubuntu100` were retired after the first `#361` pull-based package restore passed. Their playbooks remove the legacy timer/service units, `/usr/local/sbin/infra3-backup-verify`, `/etc/infra3/backup.env`, and `/var/lib/infra3/backup-status.json`.

Alerts are delivered centrally by the `alert-bridge` sidecar inside `services/otlp/compose.yaml` on `data00` using OpenBao `tmpfs` secrets (no plaintext `/etc/infra3/alert.env` on hosts).

Check on `dokploy00`: `systemctl list-timers infra3-backup-verify.timer infra3-openbao-digest-watch.timer` shows active timers.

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

### 4.3 Storage machine (`#361`)

`scripts/storage_backup.sh` sets the machine up, runs the daily package and restores. Installing on a machine that serves production is a production change: the owner approves it and is present.

Needed on the machine: `curl`, `jq`, `rclone`, `age`, `zstd`, `git`; the RustFS `1.1.0` server and `rc` client binaries with their `sha256`; a clone of this repository (`repo_path`); one SSH key per export user.

Setup config (a `0600` JSON file; values come from 1Password; delete the file after `setup`):

| Keys | Meaning |
| --- | --- |
| `rustfs_binary_src`, `rustfs_sha256`, `rc_binary_src`, `rc_sha256` | binaries to install; an unpinned binary is refused |
| `root_access_key`, `root_secret_key` | store root; written to the service environment file only |
| `local_bucket`, `local_endpoint` | hot bucket and `http://127.0.0.1:<rustfs_port>` |
| `local_access_key`, `local_secret_key`, `operator_access_key`, `operator_secret_key` | writer and operator keys that `setup` creates |
| `owner_r2_bucket`, `owner_r2_endpoint`, `owner_r2_access_key`, `owner_r2_secret_key` | off-site bucket and its object token |
| `drive_root_folder_id`, `drive_token_json` | Google Drive destination |
| `age_pubkey` | recipient of the daily package; no private key goes on the machine |
| `sources` | list of `{name, host, user, ssh_key}` |
| `repo_path` | repository clone with an upstream branch; every run pulls it, bundles it and requires its declared state backends in the package |
| `data_dir` | hot store directory, outside Docker (default `/srv/storage`) |
| `watchdog_url`, `heartbeat_token` | `storage-backup` heartbeat (registered in `services/watchdog/sources.json`, dedicated `storage_backup_heartbeat_token`, `#361`) |

```bash
sudo bash scripts/storage_backup.sh setup --config /root/storage-setup.json
```

The store listens on `127.0.0.1` only, and its web console is off. To restore from the hot store, the restore machine's key runs only the export command, in `root`'s `authorized_keys`:

```text
command="/usr/local/sbin/storage_backup.sh export --config /etc/infra3/storage-backup.json",restrict ssh-ed25519 <public key>
```

Restore runs on the operator's machine, which holds the `age` private key, into an empty directory, a new Postgres database per dump and new buckets. `--date YYYY-MM-DD` picks a day; the newest is the default:

```bash
bash scripts/storage_backup.sh restore --ssh-src root@<storage machine> --identity <age key file> \
  --target-dir <empty directory> --report <report.json> \
  --pg-container <scratch postgres> --s3-restore-endpoint <scratch S3> --s3-restore-ak <key> --s3-restore-sk <secret>
```

A downloaded Drive or bucket package restores with `--package <file>` in place of `--ssh-src`. A package that lacks a source restores what it holds, reports `ok: false` with the names in `missing`, and exits non-zero; pick another day with `--date`. Redis dumps are unpacked under the target directory, not loaded. Old copies are not pruned yet: when the hot bucket reaches its quota the daily run reports `disk_guard_refused` and writes only off-site.

## 5. Rebuild from zero order

1. Install PVE host and configure L1 rescue access (1Password runbook).
2. Apply `stacks/00-foundation` from `ops00`.
3. Bring up `dokploy00` and verify OpenBao auto-unseals via `op read` retries. If `dokploy00` is rebuilt while `prod00`/`data00` survive, run the 4-step OpenBao Raft restore (`stop/mask infra3-openbao-unseal` -> throwaway `init -key-shares=1 -key-threshold=1` & unseal -> `bao operator raft snapshot restore -force` -> restart & unseal with the escrowed unseal key from 1Password), then run `stacks/15-secrets/provision.py` (`#528`) for `--app portal --env production`, `--backup-host dokploy00`, and `--approle-host dokploy00 --ssh-host <user@dokploy00>`.
4. Apply `stacks/10-base`, `15-secrets`, `20-platform`, and `30-apps` via GitHub-hosted CI with Cloudflare Access service tokens (after verifying Section 1 locks).
5. Verify the backup package off-host into scratch stores (including OpenBao Raft unseal and OpenTofu `.tfstate` decryption), then load verified dumps into the **empty** rebuilt `prod00` Postgres and `data00` RustFS stores (`load` refuses any non-empty target with exit `2`):
   ```bash
   bash scripts/storage_backup.sh restore --package <package.tar.age> --identity <age key file> \
     --target-dir <empty restore dir> --report <restore-report.json> \
     --pg-container <scratch pg> --s3-restore-endpoint <scratch S3> \
     --s3-restore-ak <ak> --s3-restore-sk <sk> \
     --openbao-verify-image openbao/openbao:2.7.4 \
     --openbao-unseal-key-file <unseal key file> \
     --tfstate-key-file <state encryption key file>

   bash scripts/storage_backup.sh load --restore-dir <empty restore dir> \
     --pg-container <target pg> --pg-db-map <container=dbname> \
     --s3-endpoint <target S3> --s3-ak <ak> --s3-sk-file <sk file> \
     --report <load-report.json>
   ```
   After damage to a live store (not an empty rebuild), the owner restores into a scratch store first, confirms counts and the marker file, pauses app writes, swaps or imports by hand, and resumes writes.
6. Re-initialize unbacked `data00` telemetry/analytics (`#363`, `#382`): seed a fresh read-only `signoz_api_key` into OpenBao `kv/ci/production/monitoring` via `stacks/15-secrets/issue_monitoring_key.py`, and re-converge OpenPanel clients via `stacks/15-secrets/issue_analytics_clients.py` inside the `24 h` rebuild budget.
7. Cut over public domains via `stacks/10-base`.

## 6. Release acceptance

After a staging apply and after a production release, `iac.yml` drives the To Do app through its public link and reads its telemetry (`.github/actions/accept/`). The journey is app code: it runs in a container of the released image, with no mount and no credential but the Access headers. Production runs the code of the commit that `production.json` pins with the journey inside the image that it names, and only reads.

It needs, per environment:

- A read-only monitoring API key in OpenBao at `kv/ci/<environment>/monitoring`, field `signoz_api_key`. The environment's 1Password vault holds the source copy.
- For staging, `VAULT_ROLE_ID` and `VAULT_SECRET_ID` of the non-production AppRole in the GitHub `staging` environment. Production uses `OPENBAO_TOKEN`.

A rebuilt monitoring store holds no API key: an administrator signs in once and creates them.
