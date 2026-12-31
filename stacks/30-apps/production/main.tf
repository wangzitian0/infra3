locals {
  names       = jsondecode(file("${path.module}/../../../names.json"))
  prod_pin    = jsondecode(file("${path.module}/../../../production.json"))
  otlp_shared = local.names.shared.otlp
  an_shared   = local.names.shared.analytics
  bao_addr = (
    trimspace(var.openbao_addr) != ""
    ? trimspace(var.openbao_addr)
    : "http://${local.names.shared.bao.internal_host}:${local.names.shared.bao.port}"
  )

  server_ids = {
    data00 = var.data00_server_id
    prod00 = var.prod00_server_id
  }

  # Derived automatically from names.json instances with a services/<app>/compose.yaml (R-012).
  app_compose_files = {
    for pair, inst in local.names.instances :
    inst.app => "services/${inst.app}/compose.yaml"
    if inst.env == "production" && fileexists("${path.module}/../../../services/${inst.app}/compose.yaml")
  }

  active_apps = {
    for app, rel_path in local.app_compose_files : app => {
      inst        = local.names.instances["${app}:production"]
      pin         = try(local.prod_pin.apps[app], null)
      raw_compose = file("${path.module}/../../../${rel_path}")
      parsed      = yamldecode(file("${path.module}/../../../${rel_path}"))
      approle     = lookup(var.approle_credentials, app, { role_id = "", secret_id = "" })
    }
    if contains(keys(local.names.instances), "${app}:production")
    && (app == "rustfs" || try(local.prod_pin.apps[app], null) != null)
  }

  # Rewrite pinned business-app images in rendered compose from production.json so runtime
  # deployments always execute the exact owner-approved vX.Y.Z@sha256 digest.
  app_image_overrides = {
    for app, cfg in local.active_apps : app => (
      cfg.pin == null ? {} : {
        for svc_name, svc in try(cfg.parsed.services, {}) : svc_name => (
          "${split(":", split("@", tostring(svc.image))[0])[0]}:${cfg.pin.version}@${lookup(cfg.pin.images, svc_name, cfg.pin.images["app"])}"
        )
        if can(svc.image) && (
          contains(keys(cfg.pin.images), svc_name)
          || (
            contains(keys(cfg.pin.images), "app")
            && can(cfg.parsed.services.app.image)
            && split(":", split("@", tostring(svc.image))[0])[0] == split(":", split("@", tostring(cfg.parsed.services.app.image))[0])[0]
          )
        )
      }
    )
  }

  compose_stacks = {
    for app, cfg in local.active_apps : "${app}_production" => {
      project_name        = "infra3-production-${app}"
      project_description = "${app} production stack pinned by production.json"
      app                 = app
      env                 = "production"
      version             = cfg.pin != null ? cfg.pin.version : "1.1.0"
      server_id           = local.server_ids[cfg.inst.machine]
      compose_file        = cfg.raw_compose
      image_overrides     = local.app_image_overrides[app]
      sdk_env = app == "rustfs" || cfg.pin == null ? null : {
        ENVIRONMENT                 = "production"
        SERVICE_VERSION             = cfg.pin.version
        GIT_COMMIT_SHA              = local.prod_pin.iac
        IMAGE_DIGEST                = try(cfg.pin.images.app, null)
        RELEASE_ID                  = local.prod_pin.train
        INFRA_SERVICE_ID            = "${app}/app"
        PORT                        = "8000"
        S3_ENDPOINT                 = cfg.inst.s3_target != null ? "http://${split("/", cfg.inst.s3_target)[0]}:9000" : null
        S3_BUCKET                   = cfg.inst.s3_target != null ? split("/", cfg.inst.s3_target)[1] : null
        S3_REGION                   = cfg.inst.s3_target != null ? "us-east-1" : null
        OTEL_EXPORTER_OTLP_ENDPOINT = "http://${local.otlp_shared.internal_host}:${local.otlp_shared.port}"
        OTEL_SERVICE_NAME           = "infra3-${app}-production"
        OPENPANEL_API_URL           = "http://${local.an_shared.internal_host}:${local.an_shared.port}"
        OPENPANEL_SCRIPT_URL        = "https://${local.an_shared.ingest_host}/op1.js"
        FORWARDED_ALLOW_IPS         = "127.0.0.1,::1"
        GITHUB_ACTIONS              = "false"
      }
      extra_env = merge(
        {
          ENVIRONMENT           = "production"
          PUBLIC_DOMAIN         = cfg.inst.domain
          APP_CONTAINER         = cfg.inst.container
          VAULT_AGENT_CONTAINER = cfg.inst.vault_agents.app
          SECRET_PATH           = cfg.inst.secret_paths.app
          VAULT_ADDR            = local.bao_addr
          VAULT_ROLE_ID         = cfg.approle.role_id
          VAULT_SECRET_ID       = cfg.approle.secret_id
        },
        app == "rustfs"
        ? { DATA_PATH = "/srv/rustfs/data" }
        : { DATA_ROOT = "/srv/infra3-prod/${app}" },
        {
          for k, cname in merge(cfg.inst.store_containers, cfg.inst.part_containers) :
          "${upper(replace(k, "-", "_"))}_CONTAINER" => cname
        },
      )
      domains = {
        (app == "rustfs" ? "s3" : "app") = {
          host         = cfg.inst.domain
          service_name = app == "rustfs" ? "s3" : "app"
          port         = app == "rustfs" ? 9000 : 8000
        }
      }
    }
  }
}

module "production_apps" {
  source = "../../../modules/stack"

  compose_stacks = local.compose_stacks
}
