output "remote_server_ids" {
  description = "Registered remote Swarm worker server IDs."
  value       = module.worker_nodes.remote_server_ids
}

output "deploy_ssh_public_key" {
  description = "Public ED25519 key to authorize on data00 and prod00."
  value       = module.worker_nodes.deploy_ssh_public_key
}
