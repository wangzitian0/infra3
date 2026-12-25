locals {
  names    = jsondecode(file("${path.module}/../../../names.json"))
  prod_pin = jsondecode(file("${path.module}/../../../production.json"))

  rustfs_inst = local.names.instances["rustfs:production"]
  canary_inst = local.names.instances["canary:production"]
  otlp_shared = local.names.shared.otlp
  an_shared   = local.names.shared.analytics

  canary_pin      = try(local.prod_pin.apps.canary, null)
  canary_enabled  = local.canary_pin != null
  canary_s3_parts = split("/", local.canary_inst.s3_target)

  rustfs_stack = {
    rustfs_production = {
      project_name        = "infra3-production-rustfs"
      project_description = "Independent production RustFS object store on data00"
      app                 = "rustfs"
      env                 = "production"
      version             = "1.1.0"
      server_id           = var.data00_server_id
      compose_file        = file("${path.module}/../../../services/rustfs/compose.yaml")
      extra_env = {
        ENVIRONMENT           = "production"
        PUBLIC_DOMAIN         = local.rustfs_inst.domain
        APP_CONTAINER         = local.rustfs_inst.container
        VAULT_AGENT_CONTAINER = local.rustfs_inst.vault_agents.app
        SECRET_PATH           = local.rustfs_inst.secret_paths.app
        VAULT_ADDR            = var.openbao_addr
        VAULT_ROLE_ID         = var.rustfs_role_id
        VAULT_SECRET_ID       = var.rustfs_secret_id
        DATA_PATH             = "/srv/rustfs/data"
      }
      domains = {
        s3 = {
          host         = local.rustfs_inst.domain
          service_name = "s3"
          port         = 9000
        }
      }
    }
  }

  canary_stack = local.canary_enabled ? {
    canary_production = {
      project_name        = "infra3-production-canary"
      project_description = "Canary todo production instance pinned by production.json"
      app                 = "canary"
      env                 = "production"
      version             = local.canary_pin.version
      server_id           = var.prod00_server_id
      compose_file        = file("${path.module}/../../../services/canary/compose.yaml")
      sdk_env = {
        ENVIRONMENT                 = "production"
        SERVICE_VERSION             = local.canary_pin.version
        GIT_COMMIT_SHA              = local.prod_pin.iac
        IMAGE_DIGEST                = try(local.canary_pin.images.app, null)
        RELEASE_ID                  = local.prod_pin.train
        INFRA_SERVICE_ID            = "canary/app"
        PORT                        = "8000"
        S3_ENDPOINT                 = "http://${local.canary_s3_parts[0]}:9000"
        S3_BUCKET                   = local.canary_s3_parts[1]
        S3_REGION                   = "us-east-1"
        OTEL_EXPORTER_OTLP_ENDPOINT = "http://${local.otlp_shared.internal_host}:${local.otlp_shared.port}"
        OTEL_SERVICE_NAME           = "infra3-canary-production"
        OPENPANEL_API_URL           = "http://${local.an_shared.internal_host}:${local.an_shared.port}"
      }
      extra_env = {
        PUBLIC_DOMAIN         = local.canary_inst.domain
        APP_CONTAINER         = local.canary_inst.container
        POSTGRES_CONTAINER    = local.canary_inst.store_containers.postgres
        REDIS_CONTAINER       = local.canary_inst.store_containers.redis
        VAULT_AGENT_CONTAINER = local.canary_inst.vault_agents.app
        SECRET_PATH           = local.canary_inst.secret_paths.app
        VAULT_ADDR            = var.openbao_addr
        VAULT_ROLE_ID         = var.canary_role_id
        VAULT_SECRET_ID       = var.canary_secret_id
        DATA_ROOT             = "/srv/infra3-prod/canary"
      }
      domains = {
        app = {
          host         = local.canary_inst.domain
          service_name = "app"
          port         = 8000
        }
      }
    }
  } : {}
}

module "production_apps" {
  source = "../../../modules/stack"

  compose_stacks = merge(local.rustfs_stack, local.canary_stack)
}
