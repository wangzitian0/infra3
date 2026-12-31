# Stack `15-secrets`

Declares OpenBao KV v2 paths, AppRoles, and policies derived from `facts.yaml` and `names.json`. 1Password Connect is retired (`R-014`); OpenBao persists encrypted storage on disk and auto-unseals via `op read` retries using the `infra3-prod` service account token.

- Keeps OpenBao version pinned and uses an explicit persistent volume mount.
- `15-secrets/prod` (`infra3-state-prod`) owns the KV mount, AppRole auth backend, and all `vault_policy` / `vault_approle_auth_backend_role` resources (both `production` and `staging`), including `infra3-ci-nonprod` scoped strictly to `kv/*/+/staging/*` with zero `sys/policies/*` or `auth/approle/role/*` permissions (`#58`, `#123`).

## Issuing the monitoring read key

`issue_monitoring_key.py` creates the read key that release acceptance reads and lets the pipeline token read it. An operator runs it with a higher-privilege token; without `--apply` it only reports. CI never runs it.

## Filling an app's entry

`provision.py --app <app> --env <env>` compares the app's OpenBao entry with its sources and prints names only. `--apply` writes. It keeps what exists and creates what is missing:

- store passwords and connection URLs follow the stores that `facts.yaml` declares for the app;
- a value issued outside arrives as `EXTERNAL_<NAME>`, for example through `op run --env-file`;
- a manifest field may declare `source` (`platform`, `generated`, `service`, `external`; infra2-sdk#680);
- a stored name with no source is kept and listed.

A change made by hand since the last run is named, and `--apply` refuses until a person passes `--accept-hand-edits` or `--revert-hand-edits`.

A stored value is replaced without `--overwrite NAME` only when the script has seen it equal to its source, so a rotation made by hand is not undone by an old source value. A value that ever came from outside and is not supplied again is reported as not compared, and the run ends with exit 3 (cannot tell); so does a supplied value that is empty. The script records what it is about to write in the entry's custom metadata first, so a run that stops half way is recognised by the next one. No workflow runs this script yet.
