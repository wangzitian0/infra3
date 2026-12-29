---
name: infra3-promote
description: Promote a train-X.Y.Z release batch of the single iac commit and app image digests via production.json.
---

# infra3-promote: version-pinned `train-X.Y.Z` promotion

Apps publish their own self-verified `vX.Y.Z` release tags and immutable image digests autonomously after `main` post-merge CI passes. `infra3` subscribes downstream to those `vX.Y.Z` tags in `staging` and groups verified updates into production release trains identified as `train-X.Y.Z`.

`production.json` pins the production train (`train`, formatted `train-X.Y.Z`), `iac` (the single 40-char commit SHA covering compose, shared modules, and host OS configuration for non-`follow: main` machines), and `apps` (per-app `vX.Y.Z` release version and `sha256:` image digests).

## Rules

1. Promotion to `production.json` is a production change and follows the Root `Production reservation` (`AGENTS.md`). Review the sanitized `tfcmt` OpenTofu plan comments posted on the PR by `plan_production_pr` and obtain live approval naming the exact `train-X.Y.Z` release train tag or commit SHA before merging. Merging the `production.json` PR to `main` is the sole human approval: it automatically triggers `iac.yml` `jobs.production` (applying all 5 production stacks with `CONFIRM_DESTROY_TARGETS=""` and minting `train-X.Y.Z`) and unlocks host `ansible-pull` timers.
2. Keep `iac` and `apps` promotions synchronized in `production.json` so rollbacks revert compose, host configuration, and digests together (`R-018`).
3. Verify each App `vX.Y.Z` release passed `staging` with the exact same image digest before preparing a production promotion PR.
4. The push run refuses a plan that deletes or replaces a resource. Apply such a stack, after a live reply from the owner immediately before each dispatch, by dispatching `iac.yml` (environment `production`, action `apply`, `target_sha` = `.iac`, `confirm_destroy_targets`), one stack at a time. It plans again and applies only a change set identical to the one recorded on the release PR before the merge. Dispatch the stacks after the refused one the same way; only the push run mints the train tag. If a change set no longer matches (a partial apply, or drift), cut a new release PR.
5. `iac.yml` `jobs.production` automatically mints tag `train-X.Y.Z` on `infra3` `main` after all 5 production stacks apply cleanly on push (verified via REST API; idempotent if the tag already points to that commit). Roll back by reverting the promotion PR and cutting `train-X.Y.Z+1` so image digests, compose, and host config revert together without mutating historical tags.

## Checks before preparing a promotion PR

1. `python3 -m lib.names --check`
2. `python3 -m formal.engine check`
3. Verify staging health and version labels match the candidate digest and `iac` commit.
4. Verify `scripts/ansible_pull_run.sh --resolve-only --source-dir . --host prod00` resolves the expected `iac` commit.
5. Confirm `ci` succeeded on the commit pinned in `.iac`. Ordinary pull requests skip the `proof` tests, and hosts pull the pin with no check of their own:
   `gh api 'repos/wangzitian0/infra3/commits/<iac-sha>/check-runs?check_name=ci' --jq '.check_runs[] | "\(.status) \(.conclusion)"'`
