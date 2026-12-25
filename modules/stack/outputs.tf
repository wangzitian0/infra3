output "deploy_ssh_public_key" {
  description = "Public ED25519 key for Dokploy remote server bootstrap (authorize on target hosts via Ansible)."
  value       = var.manage_deploy_ssh_key ? trimspace(tls_private_key.deploy[0].public_key_openssh) : null
}

output "remote_server_ids" {
  description = "Map of remote server name to Dokploy server ID."
  value       = { for k, s in dokploy_server.remote : k => s.id }
}

output "project_ids" {
  description = "Map of compose stack key to Dokploy project ID."
  value       = { for k, p in dokploy_project.stack : k => p.id }
}

output "compose_ids" {
  description = "Map of compose stack key to Dokploy compose ID."
  value       = { for k, c in dokploy_compose.stack : k => c.id }
}

output "compose_statuses" {
  description = "Map of compose stack key to last reported Dokploy status."
  value       = { for k, d in dokploy_deployment.redeploy : k => d.status }
}
