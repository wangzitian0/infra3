output "compose_ids" {
  description = "Managed staging app compose IDs."
  value       = module.staging_apps.compose_ids
}
