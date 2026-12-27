# Module `modules/stack`

Single reusable OpenTofu module encapsulating the Dokploy provider (`>= v0.1.0`, Dokploy `>= 0.31.9`). No other stack or module may declare the Dokploy provider directly.

## Contract

- Inputs: `(app, env, version)` coordinates, derived names from `names.json`, compose path under `services/`, inline sidecar config files, and runtime environment variables from the `infra2-sdk` contract. The key list lives in one place: the schema vendored at `services/canary/sdk_shared_env.yaml` (pinned by `services/canary/sdk.lock`); `modules/stack/variables.tf` and `rendered_env` must stay inside it, which `tests/test_iac_stacks.py` and the Z3 env clauses enforce.
- Inline configs: embeds sidecar files into compose `configs:` with literal `$` escaped as `$$`.
- TLS routing: sets `tls=true` (no `certresolver`) on Traefik routes because TLS terminates at Cloudflare Tunnel.
- Health verification: Dokploy provider v0.1.0 warns rather than fails on initial remote deploy errors; CI verifies live container health and version tags directly after apply.
