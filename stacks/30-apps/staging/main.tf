locals {
  names       = jsondecode(file("${path.module}/../../../names.json"))
  otlp_shared = local.names.shared.otlp
  an_shared   = local.names.shared.analytics
  bao_addr = (
    trimspace(var.openbao_addr) != ""
    ? trimspace(var.openbao_addr)
    : "http://${local.names.shared.bao.internal_host}:${local.names.shared.bao.port}"
  )

  # 1-line-per-app onboarding registry (preserves literal compose path tokens for R-020).
  app_compose_files = {
    rustfs = "services/rustfs/compose.yaml"
    canary = "services/canary/compose.yaml"
  }

  active_apps = {
    for app, rel_path in local.app_compose_files : app => {
      inst        = local.names.instances["${app}:staging"]
      raw_compose = file("${path.module}/../../../${rel_path}")
      parsed      = yamldecode(file("${path.module}/../../../${rel_path}"))
      approle     = lookup(var.approle_credentials, app, { role_id = "", secret_id = "" })
    }
    if contains(keys(local.names.instances), "${app}:staging")
  }

  app_primary_images = {
    for app, cfg in local.active_apps : app => tostring(
      try(cfg.parsed.services.app.image, cfg.parsed.services.s3.image)
    )
  }

  app_versions = {
    for app, img in local.app_primary_images : app => split(":", split("@", img)[0])[1]
  }

  app_digests = {
    for app, img in local.app_primary_images : app => (
      length(split("@", img)) > 1 ? split("@", img)[1] : null
    )
  }

  compose_stacks = {
    for app, cfg in local.active_apps : "${app}_staging" => {
      project_name        = "infra3-staging-${app}"
      project_description = "${app} staging stack on ubuntu100"
      app                 = app
      env                 = "staging"
      version             = local.app_versions[app]
      server_id           = null
      compose_file        = cfg.raw_compose
      sdk_env = cfg.inst.s3_target == null ? null : {
        ENVIRONMENT                 = "staging"
        SERVICE_VERSION             = local.app_versions[app]
        IMAGE_DIGEST                = local.app_digests[app]
        INFRA_SERVICE_ID            = "${app}/app"
        PORT                        = "8000"
        S3_ENDPOINT                 = "http://${split("/", cfg.inst.s3_target)[0]}:9000"
        S3_BUCKET                   = split("/", cfg.inst.s3_target)[1]
        S3_REGION                   = "us-east-1"
        OTEL_EXPORTER_OTLP_ENDPOINT = "http://${local.otlp_shared.internal_host}:${local.otlp_shared.port}"
        OTEL_SERVICE_NAME           = "infra3-${app}-staging"
        OPENPANEL_API_URL           = "http://${local.an_shared.internal_host}:${local.an_shared.port}"
      }
      extra_env = merge(
        {
          ENVIRONMENT           = "staging"
          PUBLIC_DOMAIN         = cfg.inst.domain
          APP_CONTAINER         = cfg.inst.container
          VAULT_AGENT_CONTAINER = cfg.inst.vault_agents.app
          SECRET_PATH           = cfg.inst.secret_paths.app
          VAULT_ADDR            = local.bao_addr
          VAULT_ROLE_ID         = cfg.approle.role_id
          VAULT_SECRET_ID       = cfg.approle.secret_id
        },
        app == "rustfs"
        ? { DATA_PATH = "/srv/rustfs-staging" }
        : { DATA_ROOT = "/srv/infra3-staging/${app}" },
        contains(keys(cfg.inst.store_containers), "postgres")
        ? { POSTGRES_CONTAINER = cfg.inst.store_containers.postgres }
        : {},
        contains(keys(cfg.inst.store_containers), "redis")
        ? { REDIS_CONTAINER = cfg.inst.store_containers.redis }
        : {},
      )
      domains = {
        primary = {
          host         = cfg.inst.domain
          service_name = app == "rustfs" ? "s3" : "app"
          port         = app == "rustfs" ? 9000 : 8000
        }
      }
    }
  }
}

module "staging_apps" {
  source = "../../../modules/stack"

  compose_stacks = local.compose_stacks
}
