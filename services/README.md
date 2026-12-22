# Service Compose Directories

Each service keeps its `compose.yaml` and sidecar config files under `services/<name>/`, migrated from `infra2` during M2-6 and M3-1.

- Replace hardcoded cross-machine addresses with environment variables pointing to `*.in.<domain>`.
- Remove `authentik` labels; protect management routes via Cloudflare Access.
- Pin container images by digest and match staging/production memory limits in `modules/stack`.
- Enable `strict` durability on RustFS buckets and keep RustFS on its own virtual disk on `data00`.
