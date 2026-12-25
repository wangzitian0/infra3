locals {
  facts = yamldecode(file("${path.module}/../../facts.yaml"))
  names = jsondecode(file("${path.module}/../../names.json"))

  otlp_domain      = "${local.names.shared.otlp.public_label}.${local.facts.domain}"
  analytics_domain = "${local.names.shared.analytics.public_label}.${local.facts.domain}"
  portal_domain    = local.names.instances["portal:production"].domain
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
      }
      extra_env = {
        PUBLIC_DOMAIN     = local.otlp_domain
        SIGNOZ_JWT_SECRET = var.signoz_jwt_secret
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
        PUBLIC_DOMAIN     = local.analytics_domain
        POSTGRES_PASSWORD = var.analytics_pg_password
        REDIS_PASSWORD    = var.analytics_redis_password
        DATABASE_URL      = "postgresql://openpanel:${var.analytics_pg_password}@analytics-postgres:5432/openpanel"
        REDIS_URL         = "redis://:${var.analytics_redis_password}@analytics-redis:6379/0"
        COOKIE_SECRET     = var.analytics_cookie_secret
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
