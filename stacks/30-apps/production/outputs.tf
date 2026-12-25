output "compose_ids" {
  description = "Managed production app compose IDs."
  value       = module.production_apps.compose_ids
}
