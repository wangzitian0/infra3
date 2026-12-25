output "staging_app_role_names" {
  description = "Expected staging AppRole names (owned and provisioned by stacks/15-secrets/prod)."
  value       = { for k, inst in local.staging_instances : k => "infra3-staging-${inst.app}" }
}
