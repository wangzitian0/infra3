# Out-of-Band Cloudflare Watchdog

Runs outside the home host on a Cloudflare Worker Cron Trigger so complete home power or fiber outages still emit alerts.

Required environment bindings (configured outside Git):

- `WATCHDOG_TARGETS`: comma-separated HTTPS probe URLs (HTTP `302` and `403` from Cloudflare Access count as edge-reachable).
- `ALERT_WEBHOOK_URL`: secret webhook destination for `RED` alerts.
