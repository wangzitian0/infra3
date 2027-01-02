# OpenTofu Stacks

Each stack keeps its own encrypted state file in Cloudflare R2 (see [`backend.tf.example`](backend.tf.example)), copied weekly to Google Drive.

| Stack | Responsibility | Applied by |
|---|---|---|
| [`00-foundation`](00-foundation/README.md) | PVE VMs, NICs, firewalls | `ops00` only |
| [`10-base`](10-base/README.md) | Cloudflare: tunnel, ingress rules, DNS, Access (excluding rescue hostnames); Dokploy machine registration | GitHub-hosted CI, the Cloudflare part after a second approval |
| [`15-secrets`](15-secrets/README.md) | OpenBao KV paths, AppRoles, and policies (no Connect Server, `R-014`) | GitHub-hosted CI |
| [`20-platform`](20-platform/README.md) | Shared services on `data00` (`otlp`, `analytics`) | GitHub-hosted CI |
| [`30-apps`](30-apps/README.md) | Per-environment app stacks (`staging` and `production` split into 2 states) | GitHub-hosted CI |

[`drift.yml`](../.github/workflows/drift.yml) plans the production stacks daily at the pinned `.iac` commit and `30-apps/staging` at the commit that staging was last applied from, never applies, and opens an issue when one differs or could not be checked. It sees only settings that a stack sets and its provider reads back: not objects added by hand, not `00-foundation`, not host configuration.

A release pull request records a keyed digest of each stack's planned changes, values included. The apply after the merge plans again and stops on any other digest. A stack whose values depend on an earlier stack of the same release can stop this way: cut a new release pull request then.
