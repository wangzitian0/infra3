# Out-of-Band Cloudflare Watchdog

Runs on a Cloudflare Worker cron every 2 minutes, so a power or fiber outage at home still sends an alert.

- Deployed by `stacks/10-base/watchdog.tf` when the `ALERT_WEBHOOK_URL` secret (a Feishu bot webhook) is set.
- Probes `home-health.<domain>`. The tunnel connector at home answers it, so any status other than 2xx means that home is unreachable.
- Sends one message when a target starts to fail, and no repeats while it stays down.
- Stores each finished outage in the `incidents` key of the `infra3-watchdog-state` KV namespace.

Availability report (R-003): save the value of `incidents` to a file, then run
`python3 scripts/availability_ledger.py --incidents <file>`.
