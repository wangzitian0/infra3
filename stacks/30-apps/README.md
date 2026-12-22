# Stack `30-apps`

Deploys application instances using [`modules/stack`](../../modules/stack/README.md) with three separate state keys so staging and preview changes never touch production state:

- `30-apps/preview` (ephemeral, serial on `ubuntu100`)
- `30-apps/staging` (latest release tag + preview-passed `infra3` commit, on `ubuntu100`)
- `30-apps/production` (pinned strictly to `production.json` digests and `iac` commit)
