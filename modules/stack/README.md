# Module `modules/stack`

Single reusable OpenTofu module encapsulating the Dokploy provider (`>= v0.1.0`, Dokploy `>= 0.31.9`). No other stack or module may declare the Dokploy provider directly.

## Contract

- Inputs: `(app, env, version)` coordinates, derived names from `names.json`, compose path under `services/`, inline sidecar config files, and runtime environment variables from the `infra2-sdk` contract. The key list lives in one place: the schema vendored at `services/canary/sdk_shared_env.yaml` (pinned by `services/canary/sdk.lock`); `modules/stack/variables.tf` and `rendered_env` must stay inside it, which `tests/test_iac_stacks.py` and the Z3 env clauses enforce.
- Inline configs: embeds sidecar files into compose `configs:` with literal `$` escaped as `$$`.
- TLS routing: sets `tls=true` (no `certresolver`) on Traefik routes because TLS terminates at Cloudflare Tunnel.
- Release order: an app whose compose file has a `release-check` service is deployed in three commands. `compose config` writes `release.yml` with every value filled in, because Dokploy clears its own environment for the first command only and Compose would otherwise read `PORT` or `DATABASE_URL` of Dokploy. `compose run release-check` lets the new image check its settings, then the schema, on the app's host with the secrets that are there. `compose up` stops the old containers. A refused check leaves them running. `release.yml` lies beside the `.env` file and holds the same login to the secret store.
- Changed database or secret agent: `compose run` recreates `postgres` or `vault-agent` before the check when the release changes them. If the new database container does not start, the release is refused and the old app container stays, but without a database: put the previous version back.
- Rollback: for a database revision that the image does not know, `start-schema` decides, as it does when the container starts; it runs read-only. For a known revision `check-schema` decides.
- A migration that removes something is refused. Release it in two steps: first a version that no longer uses the table or column, then the version that removes it, with that table in `schema_check.ignore_tables` of its `runtime-hooks.manifest.json`; take the entry out in the release after. The entry turns the comparison off for the whole table. Nothing in `infra2-sdk` lets a removed enum type or label pass.
- Identity: `GIT_COMMIT_SHA` is never sent, the image carries its own; `CONFIGURATION_SHA256` is the hash of the compose file and the plain settings that Dokploy is handed. Values inside the secret store are not in it.
- Failed deployment: `dokploy_deployment` of provider v0.1.0 returns an error and keeps the old triggers, so the apply is red and the next one deploys again. CI verifies container health and version after an apply as well.
