---
name: infra3-promote
description: Promote compose commits (iac), host configuration commits (hosts), and app image digests via production.json.
---

# infra3-promote: version-pinned promotion

`production.json` pins three separate fields: `iac` (compose and module commit), `hosts` (host OS configuration commit for non-`follow: main` machines), and `apps` (per-app release version and image digests).

## Rules

1. Promotion to `production.json` is a production change and follows the Root `Production reservation` (`AGENTS.md`). Stop and obtain live approval naming the exact commit SHA or release tag before merging a `production.json` promotion.
2. Keep `iac` and `hosts` promotions in separate PRs so opening a staging port or firewall rule never pulls unverified compose changes into production.
3. Verify `preview` and `staging` passed with the exact same image digest before preparing a production promotion PR.
4. Roll back by reverting the promotion PR so image digests and compose revert together.

## Checks before preparing a promotion PR

1. `python3 -m lib.names --check`
2. `python3 -m lib.validate`
3. Verify staging health and version labels match the candidate digest and `iac` commit.
4. Verify `scripts/ansible_pull_run.sh --resolve-only --source-dir . --host prod00` resolves the expected `hosts` commit.
