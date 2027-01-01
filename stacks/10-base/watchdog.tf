# Out-of-band watchdog (R-022): runs at Cloudflare, so it still alerts when home is offline.
# The Worker needs watchdog_config_json: a watchdog that cannot alert is a false green.
# The D1 database stores the 3-table state (heartbeats, sla_hourly, schedules). The legacy KV
# namespace remains declared (unbound) so rollback never plans to destroy outage history.
locals {
  watchdog_enabled = nonsensitive(trimspace(var.watchdog_config_json) != "")
  watchdog_cfg     = local.watchdog_enabled ? jsondecode(var.watchdog_config_json) : {}
  # Single source for the heartbeat list: the repo-level formal extractor reads the same file.
  watchdog_heartbeats_json = jsonencode(
    jsondecode(file("${path.module}/../../services/watchdog/sources.json"))
  )
  # Every public route is probed from outside, through its Access gate. Only 200 passes: a
  # redirect is the gate or a login page, not the app.
  watchdog_route_targets_json = jsonencode([
    for k, r in local.enabled_opt_in_routes : {
      name        = k
      environment = r.environment
      url         = "https://${r.hostname}${r.health_path}"
      statuses    = [200]
      severity    = r.environment == "production" ? "P0" : "P2"
      gated       = r.access != "public"
      # An app that exports the manifest of infra2-sdk keeps its contract: the health page answers
      # 200 while the process runs, and its JSON body says whether the app works.
      health_body = fileexists("${path.module}/../../services/${split(":", k)[0]}/env.manifest.json")
    }
  ])
}

resource "cloudflare_workers_kv_namespace" "watchdog" {
  account_id = var.cloudflare_account_id
  title      = "infra3-watchdog-state"

  lifecycle {
    prevent_destroy = true # retains legacy outage history for zero-destroy rollback
  }
}

resource "cloudflare_d1_database" "watchdog" {
  account_id = var.cloudflare_account_id
  name       = "infra3-watchdog"

  read_replication = {
    mode = "disabled"
  }

  lifecycle {
    prevent_destroy = true # holds live heartbeat, SLA, and schedule state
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
      type = "d1"
      name = "WATCHDOG_DB"
      id   = cloudflare_d1_database.watchdog.id
    },
    {
      type = "plain_text"
      name = "WATCHDOG_TARGETS"
      text = "https://${local.control_plane_routes.home_health.hostname}/"
    },
    {
      type = "plain_text"
      name = "WATCHDOG_TARGETS_JSON"
      text = local.watchdog_route_targets_json
    },
    {
      type = "secret_text"
      name = "CF_ACCESS_CLIENT_ID"
      text = cloudflare_zero_trust_access_service_token.watchdog.client_id
    },
    {
      type = "secret_text"
      name = "CF_ACCESS_CLIENT_SECRET"
      text = cloudflare_zero_trust_access_service_token.watchdog.client_secret
    },
    {
      type = "secret_text"
      name = "CF_ACCESS_STAGING_CLIENT_ID"
      text = cloudflare_zero_trust_access_service_token.watchdog_staging.client_id
    },
    {
      type = "secret_text"
      name = "CF_ACCESS_STAGING_CLIENT_SECRET"
      text = cloudflare_zero_trust_access_service_token.watchdog_staging.client_secret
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
      name = "STORAGE_BACKUP_HEARTBEAT_TOKEN"
      text = try(local.watchdog_cfg.storage_backup_heartbeat_token, "")
    },
    {
      type = "secret_text"
      name = "WATCHDOG_STATUS_TOKEN"
      text = try(local.watchdog_cfg.status_token, "")
    },
    {
      type = "secret_text"
      name = "WATCHDOG_AUTH_TOKEN"
      text = try(local.watchdog_cfg.auth_token, "")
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
