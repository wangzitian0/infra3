locals {
  names = jsondecode(file("${path.module}/../../../names.json"))

  rustfs_inst = local.names.instances["rustfs:staging"]
  canary_inst = local.names.instances["canary:staging"]
  otlp_shared = local.names.shared.otlp
  an_shared   = local.names.shared.analytics

  canary_s3_parts  = split("/", local.canary_inst.s3_target)
  canary_s3_host   = local.canary_s3_parts[0]
  canary_s3_bucket = local.canary_s3_parts[1]
}

module "staging_apps" {
  source = "../../../modules/stack"

  compose_stacks = {
    rustfs_staging = {
      project_name        = "infra3-staging-rustfs"
      project_description = "Independent staging RustFS object store on ubuntu100"
      app                 = "rustfs"
      env                 = "staging"
      version             = "1.1.0"
      server_id           = null
      compose_file        = file("${path.module}/../../../services/rustfs/compose.yaml")
      extra_env = {
        ENVIRONMENT           = "staging"
        PUBLIC_DOMAIN         = local.rustfs_inst.domain
        APP_CONTAINER         = local.rustfs_inst.container
        VAULT_AGENT_CONTAINER = local.rustfs_inst.vault_agents.app
        SECRET_PATH           = local.rustfs_inst.secret_paths.app
        VAULT_ADDR            = var.openbao_addr
        VAULT_ROLE_ID         = var.rustfs_role_id
        VAULT_SECRET_ID       = var.rustfs_secret_id
        DATA_PATH             = "/srv/rustfs-staging"
      }
      domains = {
        s3 = {
          host         = local.rustfs_inst.domain
          service_name = "s3"
          port         = 9000
        }
      }
    }

    canary_staging = {
      project_name        = "infra3-staging-canary"
      project_description = "Canary todo staging instance on ubuntu100"
      app                 = "canary"
      env                 = "staging"
      version             = var.canary_version
      server_id           = null
      compose_file        = file("${path.module}/../../../services/canary/compose.yaml")
      sdk_env = {
        ENVIRONMENT                 = "staging"
        SERVICE_VERSION             = var.canary_version
        IMAGE_DIGEST                = var.canary_image_digest
        INFRA_SERVICE_ID            = "canary/app"
        PORT                        = "8000"
        S3_ENDPOINT                 = "http://${local.canary_s3_host}:9000"
        S3_BUCKET                   = local.canary_s3_bucket
        S3_REGION                   = "us-east-1"
        OTEL_EXPORTER_OTLP_ENDPOINT = "http://${local.otlp_shared.internal_host}:${local.otlp_shared.port}"
        OTEL_SERVICE_NAME           = "infra3-canary-staging"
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
        DATA_ROOT             = "/srv/infra3-staging/canary"
      }
      domains = {
        app = {
          host         = local.canary_inst.domain
          service_name = "app"
          port         = 8000
        }
      }
    }
  }
}
