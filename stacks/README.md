# OpenTofu Stacks

Each stack keeps its own encrypted state file in Cloudflare R2 (see [`backend.tf.example`](backend.tf.example)), copied weekly to Google Drive.

| Stack | Responsibility | Applied by |
|---|---|---|
| [`00-foundation`](00-foundation/README.md) | PVE VMs, NICs, firewalls, `gateway00` Tunnel resource, non-rescue Access apps | `ops00` only (design v1.3) |
| [`10-base`](10-base/README.md) | Dokploy machine registration, public Tunnel ingress rules, DNS (excluding rescue hostnames) | CI (`runner00`) |
| [`15-secrets`](15-secrets/README.md) | OpenBao KV paths, AppRoles, and policies fed from 1Password Connect | CI (`runner00`) |
| [`20-platform`](20-platform/README.md) | Shared services on `data00` (`otlp`, `analytics`) | CI (`runner00`) |
| [`30-apps`](30-apps/README.md) | Per-environment app stacks (`preview`, `staging`, `production` split into 3 states) | CI (`runner00`) |
