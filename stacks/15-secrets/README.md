# Stack `15-secrets`

Declares OpenBao KV v2 paths, AppRoles, and policies derived from `facts.yaml` and `names.json`. 1Password Connect is retired (`R-014`); OpenBao persists encrypted storage on disk and auto-unseals via `op read` retries using the `infra3-prod` service account token.

- Keeps OpenBao version pinned and uses an explicit persistent volume mount.
- `15-secrets/prod` (`infra3-state-prod`) owns the KV mount, AppRole auth backend, and all `vault_policy` / `vault_approle_auth_backend_role` resources (both `production` and `staging`).
- `15-secrets/nonprod` (`infra3-state-nonprod`) authenticates as `infra3-ci-nonprod` with `kv/*/+/staging/*`-only access and zero `sys/policies/*` or `auth/approle/role/*` permissions (`#58`).
