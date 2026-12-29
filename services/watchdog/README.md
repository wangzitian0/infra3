# Out-of-Band Cloudflare Watchdog

Runs on a Cloudflare Worker cron every 5 minutes (`*/5 * * * *`, `300s`) outside the home network, so power, fiber, or in-band alert-pipeline outages still alert.

- Deployed by `stacks/10-base/watchdog.tf` when `WATCHDOG_CONFIG_JSON` is populated.
- Backed by a 3-table Cloudflare D1 database (`WATCHDOG_DB`, `prevent_destroy = true`):
  - `heartbeats`: latest state per `(environment, name)` source (`platform-alerting-probes`: `60s * 3 = 180s < 300s`; `ops-checks-scheduler`: `93600s`).
  - `sla_hourly` (`WITHOUT ROWID`): hourly `(expected, received, healthy)` buckets per source, pre-initialized on cron ticks so silent hours are counted.
  - `schedules`: cadence tracking (`daily_report`, `weekly_report`, `monthly_report`, `weekly_email_heartbeat`) plus `watchdog_cron` runtime state (`outages` retained for `400` days with millisecond precision, `active_alerts`, `suppressed`, `failing_urls`, cold-start grace anchor, and Resend daily send cap counter `<= 100/day`).
- The legacy `cloudflare_workers_kv_namespace.watchdog` stays declared (unbound) with `prevent_destroy = true` for zero-destroy rollback.
- Exposes `GET /health`, `POST /heartbeat` (bearer `HEARTBEAT_TOKEN`; `ops-checks-scheduler` v2 `ok: true` accepts optional `report_mode` of `daily|weekly|monthly` or matching `detail` prefix to update `schedules`), `GET /status` (includes read-only `sla_rollups` and `schedules` summaries) and `GET /outages` (bearer `WATCHDOG_STATUS_TOKEN`), plus authenticated on-demand triggers at `POST|GET /trigger` (and backward-compatible `/` and `/probe`, bearer `WATCHDOG_AUTH_TOKEN || WATCHDOG_STATUS_TOKEN`).
- On-demand Worker `/trigger` accepts `type` via JSON body or query parameter: `probe` (read-only HTTP target check, optional `target`), `evaluate` (read-only target + heartbeat evaluation, default on `/trigger`), `run` (full cron-equivalent cycle, optional `force_notify`, 5-minute manual no-op coalescing), `notify_test` (non-red diagnostic delivery test), `email_heartbeat` (on-demand Resend liveness email updating `schedules.weekly_email_heartbeat` and `watchdog_cron` `meta_json`, capped at `100/day`), and `status` (status snapshot).
- On-demand report and governance CLI: `scripts/watchdog_report.py --request-type` accepts `report` (full `daily|weekly|monthly` report), `governance`, `health`, `worker_probe`, `worker_evaluate`, `worker_run`, `notify_test`, and `email_heartbeat` (also via `--request-json` or `WATCHDOG_TRIGGER_JSON`).
- Read-only paths (`/health`, `/status`, `/outages`, `/trigger` `probe`/`evaluate`/`status`/`notify_test`) perform zero D1 writes.
- Pages `infra3 push` via Feishu Open Platform app card (`feishu_app`), falls back to Resend email when Feishu or `ALERT_WEBHOOK_URL` delivery fails (with a weekly email liveness heartbeat capped at `100/day`), and preserves webhook retry-on-reject.
- Suppresses an entrypoint alert only when the fresh v2 `production:platform-alerting-probes` heartbeat proves the in-band runner already delivered that route's alert (`ok !== false`). Only an explicit `schema === 2 && ok === true` heartbeat clears active `heartbeat-stale` or `heartbeat-unhealthy` alerts.
