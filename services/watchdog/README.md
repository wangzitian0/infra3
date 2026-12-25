# Out-of-Band Cloudflare Watchdog

Runs on a Cloudflare Worker cron every 30 minutes outside the home network, so power, fiber, or in-band alert-pipeline outages still alert.

- Deployed by `stacks/10-base/watchdog.tf` when `WATCHDOG_CONFIG_JSON` is populated.
- Exposes `GET /health`, `POST /heartbeat` (bearer `HEARTBEAT_TOKEN`), `GET /status` and `GET /outages` (bearer `WATCHDOG_STATUS_TOKEN`).
- Coalesces KV writes within Cloudflare's free tier (`<= 200 puts/day` worst case: `1800s` heartbeat refresh, `<= 24` verdict changes/day; `ops-checks-scheduler` `43200s` / `<= 2`).
- Pages `infra3 push` via Feishu Open Platform app card (`feishu_app`), falls back to Resend email when Feishu delivery fails, and supports `ALERT_WEBHOOK_URL` mode.
- Suppresses an entrypoint alert only when the fresh v2 `production:platform-alerting-probes` heartbeat proves the in-band runner already delivered that route's alert (`ok !== false`).
- Records finished outage edges in `watchdog:state.outages` (and JSONL `incidents` for `scripts/availability_ledger.py`).
