# Out-of-Band Cloudflare Watchdog

Runs on a Cloudflare Worker cron every 5 minutes (`*/5 * * * *`, `300s` heartbeat floor) outside the home network, so power, fiber, or in-band alert-pipeline outages still alert.

- Deployed by `stacks/10-base/watchdog.tf` when `WATCHDOG_CONFIG_JSON` is populated.
- Exposes `GET /health`, `POST /heartbeat` (bearer `HEARTBEAT_TOKEN`), `GET /status` and `GET /outages` (bearer `WATCHDOG_STATUS_TOKEN`), plus authenticated on-demand triggers at `POST|GET /trigger` (and backward-compatible `/` and `/probe`, bearer `WATCHDOG_AUTH_TOKEN || WATCHDOG_STATUS_TOKEN`).
- On-demand Worker `/trigger` accepts `type` via JSON body or query parameter: `probe` (read-only HTTP target check, optional `target`), `evaluate` (read-only target + heartbeat evaluation, default on `/trigger`), `run` (full cron-equivalent cycle, optional `force_notify`, 5-minute manual KV coalescing), `notify_test` (non-red diagnostic delivery test), and `status` (status snapshot).
- On-demand report and governance CLI: `scripts/watchdog_report.py --request-type` accepts `report` (full `daily|weekly|monthly` report), `governance`, `health`, `worker_probe`, `worker_evaluate`, `worker_run`, and `notify_test` (also via `--request-json` or `WATCHDOG_TRIGGER_JSON`).
- Coalesces KV writes within Cloudflare's free tier (`300s` heartbeat refresh, `<= 24` verdict changes/day; `ops-checks-scheduler` `43200s` / `<= 2`; manual no-op `run` coalesced within `300s`).
- Pages `infra3 push` via Feishu Open Platform app card (`feishu_app`), falls back to Resend email when Feishu delivery fails, and supports `ALERT_WEBHOOK_URL` mode.
- Suppresses an entrypoint alert only when the fresh v2 `production:platform-alerting-probes` heartbeat proves the in-band runner already delivered that route's alert (`ok !== false`).
- Records finished outage edges in `watchdog:state.outages` (and JSONL `incidents` for `scripts/availability_ledger.py`).
