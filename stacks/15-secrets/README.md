# Stack `15-secrets`

Declares OpenBao KV v2 paths, AppRoles, and policies derived from `facts.yaml` and `names.json`, sourcing static values through the local 1Password Connect instance on `dokploy00`.

- Keeps OpenBao version pinned and uses an explicit persistent volume mount.
- Avoids hitting 1Password service-account rate limits during CI plans by reading from local Connect.
