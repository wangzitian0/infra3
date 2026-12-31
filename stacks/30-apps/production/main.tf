module "production_apps" {
  source = "../../../modules/stack"

  app_environment     = "production"
  openbao_addr        = var.openbao_addr
  approle_credentials = var.approle_credentials
  server_ids = {
    data00 = var.data00_server_id
    prod00 = var.prod00_server_id
  }
}
