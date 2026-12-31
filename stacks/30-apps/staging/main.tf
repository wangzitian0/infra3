locals {
  names       = jsondecode(file("${path.module}/../../../names.json"))
  otlp_shared = local.names.shared.otlp
  an_shared   = local.names.shared.analytics
  bao_addr = (
    trimspace(var.openbao_addr) != ""
    ? trimspace(var.openbao_addr)
    : "http://${local.names.shared.bao.internal_host}:${local.names.shared.bao.port}"
  )

  # Derived automatically from names.json instances with a services/<app>/compose.yaml (R-012).
  app_compose_files = {
    for pair, inst in local.names.instances :
    inst.app => "services/${inst.app}/compose.yaml"
    if inst.env == "staging" && fileexists("${path.module}/../../../services/${inst.app}/compose.yaml")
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
    for app, img in local.app_primary_images : app => (
      app == "canary" && trimspace(var.canary_version) != ""
      ? trimspace(var.canary_version)
      : split(":", split("@", img)[0])[1]
    )
  }

  app_digests = {
    for app, img in local.app_primary_images : app => (
      app == "canary" && trimspace(var.canary_image_digest) != ""
      ? trimspace(var.canary_image_digest)
      : (length(split("@", img)) > 1 ? split("@", img)[1] : null)
    )
  }

  app_image_overrides = {
    for app, cfg in local.active_apps : app => (
      app != "canary" || local.app_digests[app] == null ? {} : {
        for svc_name, svc in try(cfg.parsed.services, {}) : svc_name => (
          "${split(":", split("@", tostring(svc.image))[0])[0]}:${local.app_versions[app]}@${local.app_digests[app]}"
        )
        if can(svc.image) && can(cfg.parsed.services.app.image)
        && split(":", split("@", tostring(svc.image))[0])[0] == split(":", split("@", tostring(cfg.parsed.services.app.image))[0])[0]
      }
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
      image_overrides     = local.app_image_overrides[app]
      sdk_env = app == "rustfs" ? null : {
        ENVIRONMENT                 = "staging"
        SERVICE_VERSION             = local.app_versions[app]
        IMAGE_DIGEST                = local.app_digests[app]
        INFRA_SERVICE_ID            = "${app}/app"
        PORT                        = "8000"
        S3_ENDPOINT                 = cfg.inst.s3_target != null ? "http://${split("/", cfg.inst.s3_target)[0]}:9000" : null
        S3_BUCKET                   = cfg.inst.s3_target != null ? split("/", cfg.inst.s3_target)[1] : null
        S3_REGION                   = cfg.inst.s3_target != null ? "us-east-1" : null
        OTEL_EXPORTER_OTLP_ENDPOINT = "http://${local.otlp_shared.internal_host}:${local.otlp_shared.port}"
        OTEL_SERVICE_NAME           = "infra3-${app}-staging"
        OPENPANEL_API_URL           = "http://${local.an_shared.internal_host}:${local.an_shared.port}"
        OPENPANEL_SCRIPT_URL        = "https://${local.an_shared.ingest_host}/op1.js"
        FORWARDED_ALLOW_IPS         = "127.0.0.1,::1"
        GITHUB_ACTIONS              = "false"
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

module "staging_apps" {
  source = "../../../modules/stack"

  compose_stacks = local.compose_stacks
}
