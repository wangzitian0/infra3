# Service Compose Directories

Each service keeps its `compose.yaml` and sidecar config files under `services/<name>/`, migrated from `infra2` during M2-6 and M3-1.

- Replace hardcoded cross-machine addresses with environment variables pointing to `*.in.<domain>`.
- Remove `authentik` labels; protect management routes via Cloudflare Access.
- Pin container images by digest and match staging/production memory limits in `modules/stack`.
- Enable `strict` durability on RustFS buckets and keep RustFS on its own virtual disk on `data00`.

## Generated App Compose Files (`#453`)

Apps with a `services/<app>/app.yaml` declaration generate `services/<app>/compose.yaml` from `app.yaml` plus `facts.yaml` (`stores` and `bucket`):

- To add an app: declare its entry in `facts.yaml`, add a concise `services/<app>/app.yaml`, and run `python3 -m lib.compose --generate`.
- To bump an app image: update `image:` in `services/<app>/app.yaml` and run `python3 -m lib.compose --generate`.
- Verify committed output with `python3 -m lib.compose --check`.
