# Single Dokploy provider encapsulation lives strictly inside modules/stack (R-016).
module "dokploy_nodes" {
  source = "../../modules/stack"

  manage_deploy_ssh_key = var.register_dokploy_servers
  remote_servers        = var.register_dokploy_servers ? local.remote_dokploy_servers : {}
}
