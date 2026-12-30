output "kv_mount_path" {
  description = "KV v2 mount path managed on OpenBao."
  value       = vault_mount.kv.path
}

output "approle_path" {
  description = "AppRole auth backend mount path."
  value       = vault_auth_backend.approle.path
}

output "ci_nonprod_role_id" {
  description = "Role ID for the scoped infra3-ci-nonprod AppRole."
  value       = vault_approle_auth_backend_role.ci_nonprod.role_id
  sensitive   = true
}

output "prod_app_role_names" {
  description = "Production AppRole names provisioned for vault-agent."
  value       = { for k, r in vault_approle_auth_backend_role.prod_apps : k => r.role_name }
}

output "staging_app_role_names" {
  description = "Staging AppRole names provisioned for vault-agent."
  value       = { for k, r in vault_approle_auth_backend_role.staging_apps : k => r.role_name }
}

output "ci_monitoring_role_ids" {
  description = "Role IDs for the scoped read-only infra3-ci-<env>-monitoring batch AppRoles."
  value       = { for k, r in vault_approle_auth_backend_role.ci_monitoring : k => r.role_id }
  sensitive   = true
}
