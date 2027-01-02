# Single app-stack definition shared by staging, production, and preview (#527).
# Derives every app from names.json and services/<app>/compose.yaml (plus production.json on
# production) with zero hardcoded app names.
locals {
  names          = jsondecode(file("${path.module}/../../names.json"))
  is_app_env     = var.app_environment != null
  app_env        = local.is_app_env ? var.app_environment : ""
  is_prod_env    = local.app_env == "production"
  prod_pin       = local.is_prod_env ? jsondecode(file("${path.module}/../../production.json")) : null
  otlp_shared    = local.names.shared.otlp
  an_shared      = local.names.shared.analytics
  app_data_roots = { production = "/srv/infra3-prod", staging = "/srv/infra3-staging", preview = "/srv/infra3-preview" }
  rustfs_paths   = { production = "/srv/rustfs/data", staging = "/srv/rustfs-staging", preview = "/srv/rustfs-preview" }
  app_descriptions = {
    production = "production stack pinned by production.json"
    staging    = "staging stack on ubuntu100"
    preview    = "preview stack on ubuntu100"
  }
  bao_addr = (
    trimspace(var.openbao_addr) != ""
    ? trimspace(var.openbao_addr)
    : "http://${local.names.shared.bao.internal_host}:${local.names.shared.bao.port}"
  )

  # What Dokploy runs for an app in place of its own `up`. The new image checks the settings and the
  # schema next to the old containers, and only `up` stops those: a refused check leaves them
  # running and the deployment red. Dokploy clears the environment of the first command alone; in the
  # next ones its own variables (PORT, DATABASE_URL) would win over the .env file. So the first
  # command writes every value into release.yml, and the next ones have nothing left to look up.
  checked_release = join(" && ", [
    "compose --profile release-check config --output release.yml",
    "docker compose -f release.yml run --rm -T release-check",
    "docker compose -f release.yml up -d --build --remove-orphans --pull always",
  ])

  # Derived automatically from names.json instances with a services/<app>/compose.yaml (R-012).
  app_compose_files = {
    for pair, inst in local.names.instances :
    inst.app => "services/${inst.app}/compose.yaml"
    if local.is_app_env && inst.env == local.app_env && fileexists("${path.module}/../../services/${inst.app}/compose.yaml")
  }

  active_apps = {
    for app, rel_path in local.app_compose_files : app => {
      inst        = local.names.instances["${app}:${local.app_env}"]
      pin         = local.is_prod_env ? try(local.prod_pin.apps[app], null) : null
      raw_compose = file("${path.module}/../../${rel_path}")
      parsed      = yamldecode(file("${path.module}/../../${rel_path}"))
      approle     = lookup(var.approle_credentials, app, { role_id = "", secret_id = "" })
      override    = lookup(var.app_overrides, app, { version = "", digest = "" })
    }
    if contains(keys(local.names.instances), "${app}:${local.app_env}")
    && (!local.is_prod_env || app == "rustfs" || try(local.prod_pin.apps[app], null) != null)
  }

  app_primary_images = {
    for app, cfg in local.active_apps : app => tostring(
      try(cfg.parsed.services.app.image, cfg.parsed.services.s3.image)
    )
  }

  app_versions = {
    for app, cfg in local.active_apps : app => (
      cfg.pin != null
      ? cfg.pin.version
      : (
        trimspace(cfg.override.version) != ""
        ? trimspace(cfg.override.version)
        : split(":", split("@", local.app_primary_images[app])[0])[1]
      )
    )
  }

  app_digests = {
    for app, cfg in local.active_apps : app => (
      cfg.pin != null
      ? try(cfg.pin.images.app, null)
      : (
        trimspace(cfg.override.digest) != ""
        ? trimspace(cfg.override.digest)
        : (length(split("@", local.app_primary_images[app])) > 1 ? split("@", local.app_primary_images[app])[1] : null)
      )
    )
  }

  app_image_overrides = {
    for app, cfg in local.active_apps : app => (
      cfg.pin != null ? {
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
        } : (
        app == "rustfs" || local.app_digests[app] == null ? {} : {
          for svc_name, svc in try(cfg.parsed.services, {}) : svc_name => (
            "${split(":", split("@", tostring(svc.image))[0])[0]}:${local.app_versions[app]}@${local.app_digests[app]}"
          )
          if can(svc.image) && can(cfg.parsed.services.app.image)
          && split(":", split("@", tostring(svc.image))[0])[0] == split(":", split("@", tostring(cfg.parsed.services.app.image))[0])[0]
        }
      )
    )
  }

  app_compose_stacks = {
    for app, cfg in local.active_apps : "${app}_${local.app_env}" => {
      project_name        = "infra3-${local.app_env}-${app}"
      project_description = "${app} ${lookup(local.app_descriptions, local.app_env, "")}"
      app                 = app
      env                 = local.app_env
      version             = local.app_versions[app]
      server_id           = local.is_prod_env ? var.server_ids[cfg.inst.machine] : null
      compose_file        = cfg.raw_compose
      inline_configs      = {}
      image_overrides     = local.app_image_overrides[app]
      deploy_on_change    = true
      command             = can(cfg.parsed.services["release-check"]) ? local.checked_release : null
      # No GIT_COMMIT_SHA: the image carries the commit that it was built from.
      sdk_env = app == "rustfs" || (local.is_prod_env && cfg.pin == null) ? null : {
        DATABASE_URL                = null
        REDIS_URL                   = null
        ENVIRONMENT                 = local.app_env
        SERVICE_VERSION             = local.app_versions[app]
        IMAGE_DIGEST                = local.app_digests[app]
        RELEASE_ID                  = local.is_prod_env ? local.prod_pin.train : null
        INFRA_SERVICE_ID            = "${app}/app"
        PORT                        = "8000"
        S3_ENDPOINT                 = cfg.inst.s3_target != null ? "http://${split("/", cfg.inst.s3_target)[0]}:9000" : null
        S3_BUCKET                   = cfg.inst.s3_target != null ? split("/", cfg.inst.s3_target)[1] : null
        S3_REGION                   = cfg.inst.s3_target != null ? "us-east-1" : null
        S3_PUBLIC_ENDPOINT          = cfg.inst.s3_public_endpoint
        OTEL_EXPORTER_OTLP_ENDPOINT = "http://${local.otlp_shared.internal_host}:${local.otlp_shared.port}"
        OTEL_SERVICE_NAME           = "infra3-${app}-${local.app_env}"
        OPENPANEL_API_URL           = "http://${local.an_shared.internal_host}:${local.an_shared.port}"
        OPENPANEL_CLIENT_ID         = null
        OPENPANEL_SCRIPT_URL        = "https://${local.an_shared.ingest_host}/op1.js"
        LLM_API_KEY                 = null
        LLM_BASE_URL                = null
        FORWARDED_ALLOW_IPS         = local.names.proxies
        GITHUB_ACTIONS              = "false"

        NEXT_PUBLIC_OTEL_EXPORTER_OTLP_ENDPOINT = local.otlp_shared.browser_endpoint
      }
      extra_env = merge(
        {
          ENVIRONMENT           = local.app_env
          PUBLIC_DOMAIN         = cfg.inst.domain
          APP_CONTAINER         = cfg.inst.container
          VAULT_AGENT_CONTAINER = cfg.inst.vault_agents.app
          SECRET_PATH           = cfg.inst.secret_paths.app
          VAULT_ADDR            = local.bao_addr
          VAULT_ROLE_ID         = cfg.approle.role_id
          VAULT_SECRET_ID       = cfg.approle.secret_id
        },
        app == "rustfs"
        ? { DATA_PATH = lookup(local.rustfs_paths, local.app_env, "") }
        : { DATA_ROOT = "${lookup(local.app_data_roots, local.app_env, "")}/${app}" },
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
          path         = "/"
        }
      }
    }
  }
}
