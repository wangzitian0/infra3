---
name: infra3-promote
description: Promote a train-X.Y.Z release batch of the single iac commit and app image digests via production.json.
---

# infra3-promote: version-pinned `train-X.Y.Z` promotion

Apps publish their own self-verified `vX.Y.Z` release tags and immutable image digests autonomously after `main` post-merge CI passes. `infra3` subscribes downstream to those `vX.Y.Z` tags in `staging` and groups verified updates into production release trains identified as `train-X.Y.Z`.

`production.json` pins the production train (`train`, formatted `train-X.Y.Z`), `iac` (the single 40-char commit SHA covering compose, shared modules, and host OS configuration for non-`follow: main` machines), and `apps` (per-app `vX.Y.Z` release version and `sha256:` image digests).

## Rules

1. Promotion to `production.json` is a production change and follows the Root `Production reservation` (`AGENTS.md`). Stop and obtain live approval naming the exact `train-X.Y.Z` release train tag or commit SHA before merging a `production.json` promotion.
2. Keep `iac` and `apps` promotions synchronized in `production.json` so rollbacks revert compose, host configuration, and digests together (`R-018`).
3. Verify each App `vX.Y.Z` release passed `staging` with the exact same image digest before preparing a production promotion PR.
4. Tag `train-X.Y.Z` on `infra3` `main` when the approved promotion PR merges. Roll back by reverting the promotion PR and cutting `train-X.Y.Z+1` so image digests, compose, and host config revert together without mutating historical tags.

## Checks before preparing a promotion PR

1. `python3 -m lib.names --check`
2. `python3 -m lib.formal check`
3. Verify staging health and version labels match the candidate digest and `iac` commit.
4. Verify `scripts/ansible_pull_run.sh --resolve-only --source-dir . --host prod00` resolves the expected `iac` commit.
