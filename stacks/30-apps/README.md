# Stack `30-apps`

Deploys application instances using [`modules/stack`](../../modules/stack/README.md) with two separate state keys so staging changes never touch production state:

- `30-apps/staging` (subscribes to autonomous App `vX.Y.Z` release tags + `infra3` `main` on `ubuntu100`)
- `30-apps/production` (pinned strictly to `production.json` `train-X.Y.Z` digests and `.iac` commit on `prod00`)

App pre-release smoke and disposable sandbox checks run autonomously inside each App repository from its own self-contained compose stack.
