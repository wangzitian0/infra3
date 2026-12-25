output "managed_route_hostnames" {
  description = "Tunnel ingress hostnames currently managed by stacks/10-base."
  value       = { for k, r in local.managed_routes : k => r.hostname }
}

output "remote_server_ids" {
  description = "Registered Dokploy remote server IDs when register_dokploy_servers is true."
  value       = module.dokploy_nodes.remote_server_ids
}

output "deploy_ssh_public_key" {
  description = "Public ED25519 key to authorize on data00 and prod00 when register_dokploy_servers is true."
  value       = module.dokploy_nodes.deploy_ssh_public_key
}
