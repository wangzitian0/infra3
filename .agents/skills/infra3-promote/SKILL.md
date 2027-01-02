---
name: infra3-promote
description: Promote a train-X.Y.Z release batch of the single iac commit and app image digests via production.json.
---

# infra3-promote: version-pinned `train-X.Y.Z` promotion

Apps publish their own self-verified `vX.Y.Z` release tags and image digests after `main` post-merge CI passes. `preview` boots the digests that one `infra3` commit pins and, when green, the `train` job issues them as `train-X.Y.Z`: an annotated tag on that commit whose message is the whole `production.json`. `staging` then deploys that train, and `production.json` promotes it.

`production.json` pins the production train (`train`), `iac` (the single 40-char commit SHA covering compose, shared modules, and host OS configuration for non-`follow: main` machines), and `apps` (per-app `vX.Y.Z` release version and `sha256:` image digests). The format and every check of it live in `.github/actions/iac/train.py`.

## Rules

1. Promotion to `production.json` is a production change and follows the Root `Production reservation` (`AGENTS.md`). Review the sanitized `tfcmt` OpenTofu plan comments posted on the PR by `plan_production_pr` and obtain live approval naming the exact `train-X.Y.Z` release train tag or commit SHA before merging. Merging the `production.json` PR to `main` is the sole human approval, unless the release changes something at Cloudflare: then `cloudflare-apply` waits for the owner's approval in the environment `production-cloudflare` before the other stacks. The merge triggers `iac.yml` (`jobs.release_checks` verifies the train; `jobs.cloudflare_apply` and `jobs.production` apply all 5 production stacks with `CONFIRM_DESTROY_TARGETS=""`, and record `applied/train-X.Y.Z`) and unlocks host `ansible-pull` timers.
2. Copy the release from the train, never write it by hand: `git fetch --tags origin && git tag -l --format='%(contents)' train-X.Y.Z | jq . > production.json`. The required check refuses a file that differs from its train (`iac`, a version or a digest), a file that differs from what the compose files at `iac` pin, or a train whose latest staging deployment did not pass acceptance (`R-018`).
Staging fails for a train with an app that has no `accept` entry in `facts.yaml` at that commit; `.github/actions/accept` tests every app of the release.
3. Never create, move or delete a `train-*` or `applied/*` tag by hand. No train for a commit means `preview` has not passed on it: dispatch `iac.yml` (environment `preview`) on `main`.
4. The push run refuses a plan that deletes or replaces a resource. Apply such a stack, after a live reply from the owner immediately before each dispatch, by dispatching `iac.yml` (environment `production`, action `apply`, `target_sha` = `.iac`, `confirm_destroy_targets`), one stack at a time. It plans again and applies only a change set identical to the one recorded on the release PR before the merge. Dispatch the stacks after the refused one the same way; the push run and a dispatch apply of `stacks/30-apps/production` (the last stack) record `applied/train-X.Y.Z`. If a change set no longer matches (a partial apply, or drift), cut a new release PR.
5. Roll back with `git revert` of the release PR, so `production.json` returns to an earlier applied train and image digests, compose, and host config revert together. The check accepts it through `applied/train-X.Y.Z` (for a release made before trains carried a manifest, through the old tag itself). No tag changes. To fix forward instead, revert on `main` and promote the train that `preview` then issues.
6. While the Cloudflare approval is open or after it is refused, the release is half done: no stack has changed, but the hosts already follow the new pin. An open approval may also hold the concurrency group `iac-production-apply`, so that no other production apply starts. Two ways out, both with the owner: re-run the failed jobs of that run and approve; or reject the open approval and then roll back as in rule 5. A rollback to a train from before #582 needs the state move of #582 reversed between the two (`stacks/00-foundation/README.md`).
7. Hold every other apply of both stacks from the start of a state move to its end. A move that stopped between its two writes leaves the resources in both states, and after an apply of the receiving stack `restore-state` may refuse while `move-state` refuses too, so no command finishes or undoes it.

## Checks before preparing a promotion PR

1. `python3 -m lib.names --check`
2. `python3 -I formal/engine/graph.py --check`
3. Verify `scripts/ansible_pull_run.sh --resolve-only --source-dir . --host prod00` resolves the expected `iac` commit.
4. Confirm `ci` succeeded on the commit pinned in `.iac`. Hosts pull the pin with no check of their own:
   `gh api 'repos/wangzitian0/infra3/commits/<iac-sha>/check-runs?check_name=ci' --jq '.check_runs[] | "\(.status) \(.conclusion)"'`
