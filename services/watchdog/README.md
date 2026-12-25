# Out-of-Band Cloudflare Watchdog

Runs outside the home host on a Cloudflare Worker Cron Trigger so complete home power or fiber outages still emit alerts.

Required environment bindings (configured outside Git):

- `WATCHDOG_TARGETS`: comma-separated HTTPS probe URLs (probes send Cloudflare Access service-token headers and require HTTP `2xx`; `302`/`403` Access redirects or denials count as failures).
- `ALERT_WEBHOOK_URL`: secret webhook destination for `RED` alerts.
