output "pool_vm_ids" {
  description = "Deterministic VMIDs of all six infra3 pool VMs"
  value       = local.all_vm_ids
}

output "gateway00_tunnel_id" {
  description = "Cloudflare Tunnel ID terminated by gateway00"
  value       = cloudflare_zero_trust_tunnel_cloudflared.gateway00.id
}

output "ci_staging_service_token_client_id" {
  description = "Client ID for the staging CI Cloudflare Access service token"
  value       = cloudflare_zero_trust_access_service_token.ci_staging.client_id
}

output "ci_production_service_token_client_id" {
  description = "Client ID for the production CI Cloudflare Access service token"
  value       = cloudflare_zero_trust_access_service_token.ci_production.client_id
}

output "access_application_domains" {
  description = "Non-rescue hostnames protected by Cloudflare Access"
  value       = { for k, app in local.access_apps : k => app.hostname }
}

output "gateway00_tunnel_token" {
  description = "Sensitive Tunnel run token injected onto gateway00 in Window 2"
  value       = data.cloudflare_zero_trust_tunnel_cloudflared_token.gateway00.token
  sensitive   = true
}

output "ci_staging_service_token_client_secret" {
  description = "Sensitive client secret for infra3-ci-staging"
  value       = cloudflare_zero_trust_access_service_token.ci_staging.client_secret
  sensitive   = true
}

output "ci_production_service_token_client_secret" {
  description = "Sensitive client secret for infra3-ci-production"
  value       = cloudflare_zero_trust_access_service_token.ci_production.client_secret
  sensitive   = true
}
