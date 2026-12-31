# Stack `15-secrets`

Declares OpenBao KV v2 paths, AppRoles, and policies derived from `facts.yaml` and `names.json`. 1Password Connect is retired (`R-014`); OpenBao persists encrypted storage on disk and auto-unseals via `op read` retries using the `infra3-prod` service account token.

- Keeps OpenBao version pinned and uses an explicit persistent volume mount.
- `15-secrets/prod` (`infra3-state-prod`) owns the KV mount, AppRole auth backend, and all `vault_policy` / `vault_approle_auth_backend_role` resources (both `production` and `staging`), including `infra3-ci-nonprod` scoped strictly to `kv/*/+/staging/*` with zero `sys/policies/*` or `auth/approle/role/*` permissions (`#58`, `#123`).

## Issuing the monitoring read key

`issue_monitoring_key.py` creates the read key that release acceptance reads and lets the pipeline token read it. An operator runs it with a higher-privilege token; without `--apply` it only reports. CI never runs it.
