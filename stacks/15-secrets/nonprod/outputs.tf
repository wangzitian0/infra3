output "staging_app_role_names" {
  description = "Staging AppRole names provisioned for vault-agent."
  value       = { for k, r in vault_approle_auth_backend_role.staging_apps : k => r.role_name }
}
