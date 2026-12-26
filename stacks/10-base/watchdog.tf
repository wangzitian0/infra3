# Out-of-band watchdog (R-022): runs at Cloudflare, so it still alerts when home is offline.
# The Worker needs watchdog_config_json: a watchdog that cannot alert is a false green.
# The KV namespace stays separate so an empty config never plans to destroy outage history.
locals {
  watchdog_enabled = nonsensitive(trimspace(var.watchdog_config_json) != "")
  watchdog_cfg     = local.watchdog_enabled ? jsondecode(var.watchdog_config_json) : {}
  watchdog_heartbeats_json = jsonencode([
    {
      environment              = "production"
      name                     = "platform-alerting-probes"
      maxAgeSeconds            = 900
      minWriteIntervalSeconds  = 300
      statusChangeWritesPerDay = 24
      severity                 = "P0"
    },
    {
      environment              = "production"
      name                     = "ops-checks-scheduler"
      maxAgeSeconds            = 93600
      minWriteIntervalSeconds  = 43200
      statusChangeWritesPerDay = 2
      severity                 = "P0"
    },
  ])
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

  observability = {
    enabled = true
  }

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
      type = "plain_text"
      name = "WATCHDOG_HEARTBEATS_JSON"
      text = local.watchdog_heartbeats_json
    },
    {
      type = "plain_text"
      name = "ALERT_DELIVERY_MODE"
      text = "feishu_app"
    },
    {
      type = "secret_text"
      name = "FEISHU_API_BASE"
      text = try(local.watchdog_cfg.feishu_api_base, "https://open.feishu.cn")
    },
    {
      type = "secret_text"
      name = "FEISHU_APP_ID"
      text = try(local.watchdog_cfg.feishu_app_id, "")
    },
    {
      type = "secret_text"
      name = "FEISHU_APP_SECRET"
      text = try(local.watchdog_cfg.feishu_app_secret, "")
    },
    {
      type = "secret_text"
      name = "FEISHU_CHAT_ID"
      text = try(local.watchdog_cfg.feishu_chat_id, "")
    },
    {
      type = "secret_text"
      name = "HEARTBEAT_TOKEN"
      text = try(local.watchdog_cfg.heartbeat_token, "")
    },
    {
      type = "secret_text"
      name = "WATCHDOG_STATUS_TOKEN"
      text = try(local.watchdog_cfg.status_token, "")
    },
    {
      type = "secret_text"
      name = "RESEND_API_KEY"
      text = try(local.watchdog_cfg.resend_api_key, "")
    },
    {
      type = "secret_text"
      name = "ALERT_EMAIL_TO"
      text = try(local.watchdog_cfg.alert_email_to, "")
    },
    {
      type = "secret_text"
      name = "ALERT_EMAIL_FROM"
      text = try(local.watchdog_cfg.alert_email_from, "")
    },
  ]
}

resource "cloudflare_workers_script_subdomain" "watchdog" {
  count       = local.watchdog_enabled ? 1 : 0
  account_id  = var.cloudflare_account_id
  script_name = cloudflare_workers_script.watchdog[0].script_name
  enabled     = true
}

resource "cloudflare_workers_cron_trigger" "watchdog" {
  count       = local.watchdog_enabled ? 1 : 0
  account_id  = var.cloudflare_account_id
  script_name = cloudflare_workers_script.watchdog[0].script_name
  schedules   = [{ cron = "*/5 * * * *" }]
}
