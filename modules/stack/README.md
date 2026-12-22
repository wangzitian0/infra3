# Module `modules/stack`

Single reusable OpenTofu module encapsulating the Dokploy provider (`>= v0.1.0`, Dokploy `>= 0.31.9`). No other stack or module may declare the Dokploy provider directly.

## Contract

- Inputs: `(app, env, version)` coordinates, derived names from `names.json`, compose path under `services/`, inline sidecar config files, and runtime environment variables matching the `infra2-sdk` contract (`DATABASE_URL`, `REDIS_URL`, `S3_*`, `OTEL_*`, `OPENPANEL_*`, `LLM_*`, `PORT`, `ENVIRONMENT`, `SERVICE_VERSION`, `GIT_COMMIT_SHA`, `IMAGE_DIGEST`, `CONFIGURATION_SHA256`, `RELEASE_ID`, `INFRA_SERVICE_ID`).
- Inline configs: embeds sidecar files into compose `configs:` with literal `$` escaped as `$$`.
- TLS routing: sets `tls=true` (no `certresolver`) on Traefik routes because TLS terminates at Cloudflare Tunnel.
- Health verification: Dokploy provider v0.1.0 warns rather than fails on initial remote deploy errors; CI verifies live container health and version tags directly after apply.
