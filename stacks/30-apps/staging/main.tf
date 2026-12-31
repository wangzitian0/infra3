module "staging_apps" {
  source = "../../../modules/stack"

  app_environment     = "staging"
  openbao_addr        = var.openbao_addr
  approle_credentials = var.approle_credentials
  app_overrides = {
    canary = {
      version = var.canary_version
      digest  = var.canary_image_digest
    }
  }
}
