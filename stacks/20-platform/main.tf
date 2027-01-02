locals {
  facts    = yamldecode(file("${path.module}/../../facts.yaml"))
  names    = jsondecode(file("${path.module}/../../names.json"))
  prod_pin = jsondecode(file("${path.module}/../../production.json"))

  expected_prod_app_containers = join(",", sort([
    for app in keys(try(local.prod_pin.apps, {})) :
    local.names.instances["${app}:production"].container
    if contains(keys(local.names.instances), "${app}:production")
    && local.names.instances["${app}:production"].machine == "prod00"
  ]))

  # environment|machine|container of each Prefect server whose jobs the evaluator watches: one for
  # every deployed app with a `prefect` service (in production: those that production.json pins).
  expected_job_servers = join(",", sort([
    for key, inst in local.names.instances : "${inst.env}|${inst.machine}|${inst.container}-prefect"
    if can(yamldecode(file("${path.module}/../../services/${inst.app}/compose.yaml")).services.prefect)
    && (inst.env != "production" || contains(keys(try(local.prod_pin.apps, {})), inst.app))
  ]))

  otlp_domain             = local.names.shared.otlp.public_host
  analytics_domain        = local.names.shared.analytics.public_host
  analytics_ingest_domain = local.names.shared.analytics.ingest_host
  portal_domain           = local.names.instances["portal:production"].domain
  openbao_addr            = trimspace(var.openbao_addr) != "" ? trimspace(var.openbao_addr) : "http://${local.names.shared.bao.internal_host}:${local.names.shared.bao.port}"
  platform_secret_path    = local.names.instances["portal:production"].secret_paths.app
}

module "platform" {
  source = "../../modules/stack"

  compose_stacks = {
    otlp = {
      project_name        = "infra3-platform-otlp"
      project_description = "Shared SigNoz observability stack on data00"
      app                 = "otlp"
      env                 = "production"
      version             = "v0.105.1"
      server_id           = var.data00_server_id
      compose_file        = file("${path.module}/../../services/otlp/compose.yaml")
      inline_configs = {
        clickhouse_config     = file("${path.module}/../../services/otlp/clickhouse-config.xml")
        clickhouse_users      = file("${path.module}/../../services/otlp/clickhouse-users.xml")
        signoz_prometheus     = file("${path.module}/../../services/otlp/prometheus.yml")
        otel_collector_config = file("${path.module}/../../services/otlp/otel-collector-config.yaml")
        alert_runner_py       = file("${path.module}/../../services/otlp/alert_runner.py")
        homer_alerts_cfg      = file("${path.module}/../../services/homer/alerts.yaml")
      }
      extra_env = {
        PUBLIC_DOMAIN                = local.otlp_domain
        INGEST_DOMAIN                = local.names.shared.otlp.ingest_host
        INTERNAL_DOMAIN              = "in.${local.facts.domain}"
        EXPECTED_PROD_APP_CONTAINERS = local.expected_prod_app_containers
        EXPECTED_JOB_SERVERS         = local.expected_job_servers
        VAULT_ADDR                   = local.openbao_addr
        VAULT_ROLE_ID                = var.portal_role_id
        VAULT_SECRET_ID              = var.portal_secret_id
        SECRET_PATH                  = local.platform_secret_path
      }
      domains = {
        signoz = {
          host         = local.otlp_domain
          service_name = "signoz"
          port         = 8080
        }
      }
    }

    analytics = {
      project_name        = "infra3-platform-analytics"
      project_description = "Shared OpenPanel analytics stack on data00"
      app                 = "analytics"
      env                 = "production"
      version             = "v2"
      server_id           = var.data00_server_id
      compose_file        = file("${path.module}/../../services/analytics/compose.yaml")
      inline_configs = {
        op_ch_config = file("${path.module}/../../services/analytics/op-config.xml")
        op_ch_users  = file("${path.module}/../../services/analytics/op-users.xml")
      }
      extra_env = {
        PUBLIC_DOMAIN   = local.analytics_domain
        INGEST_DOMAIN   = local.analytics_ingest_domain
        VAULT_ADDR      = local.openbao_addr
        VAULT_ROLE_ID   = var.portal_role_id
        VAULT_SECRET_ID = var.portal_secret_id
        SECRET_PATH     = local.platform_secret_path
      }
      domains = {
        openpanel = {
          host         = local.analytics_domain
          service_name = "op-dashboard"
          port         = 3000
        }
      }
    }

    homer = {
      project_name        = "infra3-platform-homer"
      project_description = "Single-page Infra3 operational dashboard on data00"
      app                 = "homer"
      env                 = "production"
      version             = "v24.12.1"
      server_id           = var.data00_server_id
      compose_file        = file("${path.module}/../../services/homer/compose.yaml")
      inline_configs = {
        homer_config = file("${path.module}/../../services/homer/config.yml")
      }
      extra_env = {
        PUBLIC_DOMAIN = local.portal_domain
      }
      domains = {
        portal = {
          host         = local.portal_domain
          service_name = "homer"
          port         = 8080
        }
      }
    }
  }
}

moved {
  from = module.platform.dokploy_domain.route["homer:status"]
  to   = module.platform.dokploy_domain.route["homer:portal"]
}
