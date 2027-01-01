# Module `modules/stack`

Single reusable OpenTofu module encapsulating the Dokploy provider (`>= v0.1.0`, Dokploy `>= 0.31.9`). No other stack or module may declare the Dokploy provider directly.

## Contract

- Inputs: `(app, env, version)` coordinates, derived names from `names.json`, compose path under `services/`, inline sidecar config files, and runtime environment variables from the `infra2-sdk` contract. The key list lives in one place: the schema vendored at `services/canary/sdk_shared_env.yaml` (pinned by `services/canary/sdk.lock`); `modules/stack/variables.tf` and `rendered_env` must stay inside it, which `tests/test_iac_stacks.py` and the Z3 env clauses enforce.
- Inline configs: embeds sidecar files into compose `configs:` with literal `$` escaped as `$$`.
- TLS routing: sets `tls=true` (no `certresolver`) on Traefik routes because TLS terminates at Cloudflare Tunnel.
- Release order: an app whose compose file has a `release-check` service is deployed with `compose run release-check && docker compose up`. The new image checks its settings, then the database schema, on the app's own host with the secrets that are there already; `up` stops the old containers, so a refused check leaves them running. It can restart `vault-agent` or the database first when the release changes them.
- Identity: `GIT_COMMIT_SHA` is never sent, the image carries its own; `CONFIGURATION_SHA256` is the hash of the compose file and the plain settings that Dokploy is handed. Values inside the secret store are not in it.
- Health verification: Dokploy provider v0.1.0 warns rather than fails on initial remote deploy errors; CI verifies live container health and version tags directly after apply.
