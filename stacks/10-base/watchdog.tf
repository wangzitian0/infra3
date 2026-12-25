# Out-of-band watchdog (R-022): runs at Cloudflare, so it still alerts when home is offline.
# The Worker needs the alert webhook: a watchdog that cannot alert is a false green.
# The namespace does not, so an empty webhook never plans to destroy the outage history.
locals {
  watchdog_enabled = nonsensitive(var.alert_webhook_url != "")
}

resource "cloudflare_workers_kv_namespace" "watchdog" {
  account_id = var.cloudflare_account_id
  title      = "infra3-watchdog-state"

  lifecycle {
    prevent_destroy = true # holds the outage history
  }
}

resource "cloudflare_workers_script" "watchdog" {
  count              = local.watchdog_enabled ? 1 : 0
  account_id         = var.cloudflare_account_id
  script_name        = "infra3-watchdog"
  main_module        = "worker.js"
  content            = file("${path.module}/../../services/watchdog/worker.js")
  compatibility_date = "2026-12-01"

  bindings = [
    {
      type         = "kv_namespace"
      name         = "WATCHDOG_STATE"
      namespace_id = cloudflare_workers_kv_namespace.watchdog.id
    },
    {
      type = "plain_text"
      name = "WATCHDOG_TARGETS"
      text = "https://${local.control_plane_routes.home_health.hostname}/"
    },
    {
      type = "secret_text"
      name = "ALERT_WEBHOOK_URL"
      text = var.alert_webhook_url
    },
  ]
}

resource "cloudflare_workers_cron_trigger" "watchdog" {
  count       = local.watchdog_enabled ? 1 : 0
  account_id  = var.cloudflare_account_id
  script_name = cloudflare_workers_script.watchdog[0].script_name
  schedules   = [{ cron = "*/2 * * * *" }]
}
