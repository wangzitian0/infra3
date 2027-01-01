# Stack `15-secrets`

Declares OpenBao KV v2 paths, AppRoles, and policies derived from `facts.yaml` and `names.json`. 1Password Connect is retired (`R-014`); OpenBao persists encrypted storage on disk and auto-unseals via `op read` retries using the `infra3-prod` service account token.

- Keeps OpenBao version pinned and uses an explicit persistent volume mount.
- `15-secrets/prod` (`infra3-state-prod`) owns the KV mount, AppRole auth backend, and all `vault_policy` / `vault_approle_auth_backend_role` resources (both `production` and `staging`), including `infra3-ci-nonprod` scoped strictly to `kv/*/+/staging/*` with zero `sys/policies/*` or `auth/approle/role/*` permissions (`#58`, `#123`).

## Issuing the monitoring read key

`issue_monitoring_key.py` creates the read key that release acceptance reads and lets the pipeline token read it. An operator runs it with a higher-privilege token; without `--apply` it only reports. CI never runs it.

## Filling an app's entry

`provision.py --app <app> --env <env>` compares the app's OpenBao entry with its sources and prints names only. `--apply` writes. It keeps what exists and creates what is missing:

- store passwords and connection URLs follow the stores that `facts.yaml` declares for the app;
- an app with a bucket and no object store key gets an account, a policy and the bucket of its own (see below);
- a value issued outside arrives as `EXTERNAL_<NAME>`, for example through `op run --env-file`;
- a manifest field may declare `source` (`platform`, `generated`, `service`, `external`; infra2-sdk#680);
- a stored name with no source is kept and listed.

A change made by hand since the last run is named, and `--apply` refuses until a person passes `--accept-hand-edits` or `--revert-hand-edits`.

A stored value is replaced without `--overwrite NAME` only when the script has seen it equal to its source, so a rotation made by hand is not undone by an old source value. A value that ever came from outside and is not supplied again is reported as not compared, and the run ends with exit 3 (cannot tell); so does a supplied value that is empty. The script records what it is about to write in the entry's custom metadata first, so a run that stops half way is recognised by the next one. No workflow runs this script yet.

### The object store key

The account is named `<app>-<env>` and its policy reaches the objects of that app's bucket only; it cannot create a bucket, so the script makes the bucket too. The key is stored in OpenBao first and then made in the store, so a run that stops half way is finished by the next one. A key with any other name was made by a person: it stays, and the store is not asked about it. An account whose key, policy or rights differ from the entry is named and never changed.

The script reads the store's root key from `kv/rustfs/<env>/app` and runs the store's own client `rc` in the pinned image of `services/rustfs/compose.yaml`, so it needs Docker on the machine that runs it. `STORE_ADDR` overrides the address when the internal one of the app is not reachable, for example through a tunnel; the key travels to that address, so use `https` outside the private network.

The same script also owns the production entries that have no app manifest (`#528`):

- `provision.py --app portal --env production` targets `kv/portal/production/app` (generates `OTLP_CLICKHOUSE_READER_PASSWORD`, `SIGNOZ_JWT_SECRET`, and missing `otlp`/`analytics` primary passwords without overwriting existing fallback keys; imports `GH_ADMIN_RO_TOKEN` and any compose key via `EXTERNAL_<NAME>`).
- `provision.py --backup-host dokploy00` targets `kv/backup/production/dokploy00` (`BACKUP_AGE_PUBKEY`, `OWNER_R2_ACCESS_KEY`, `OWNER_R2_SECRET_KEY`, `OWNER_R2_BUCKET`, `OWNER_R2_S3_ENDPOINT` via `EXTERNAL_<NAME>`).
- `provision.py --approle-host dokploy00 [--approle-dir /etc/openbao/approle] [--ssh-host user@host]` checks and (with `--apply`) writes only missing or invalid `0600` AppRole files (`snapshot-{role_id,secret_id}`, `backup-env-{role_id,secret_id}`, `trigger-{role_id,secret_id}`).

## Filling the pipeline's secrets

`pipeline_secrets.py --env <environment>` compares a GitHub environment with what the workflows ask of it and prints names only. It lists what is missing, what no job uses, what has no record and what was changed by hand. `--apply` writes every value supplied as `SRC_<NAME>`:

```sh
op run --env-file <file outside this repository> -- uv run python stacks/15-secrets/pipeline_secrets.py --env staging --apply
```

The file sets `SYNC_ENV=<environment>` and maps each `SRC_<NAME>` to its 1Password reference. It stays outside the repository, which holds no 1Password ID. `--issue STAGING_<APP>` (also `PROD_<APP>`, `VAULT`) issues an AppRole pair from OpenBao and writes it to every environment that uses it.

GitHub returns no secret value. The script records the time GitHub gives each secret it writes in the environment variable `SECRETS_SYNC_RECORD`, and a later time is named as a change by hand. `--apply` replaces a held value, also with `--issue`, only when the script wrote it and nobody touched it since, or when `--overwrite NAME` names it. `--adopt` writes no secret: it records the present times, so changes by hand show from then on. A write to `production` or `production-plan` is a production secret write. An operator runs this; no workflow does.
