output "pool_vm_ids" {
  description = "Deterministic VMIDs of all six infra3 pool VMs"
  value       = local.all_vm_ids
}

output "gateway00_tunnel_id" {
  description = "Cloudflare Tunnel ID terminated by gateway00"
  value       = cloudflare_zero_trust_tunnel_cloudflared.gateway00.id
}

output "ci_staging_service_token_id" {
  description = "Cloudflare Access service token resource ID for infra3-ci-staging (used by stacks/10-base policies)"
  value       = cloudflare_zero_trust_access_service_token.ci_staging.id
}

output "ci_production_service_token_id" {
  description = "Cloudflare Access service token resource ID for infra3-ci-production (used by stacks/10-base policies)"
  value       = cloudflare_zero_trust_access_service_token.ci_production.id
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
  description = "Foundation control-plane hostnames protected by Cloudflare Access"
  value       = { for k, app in local.access_apps : k => app.hostname }
}

output "access_application_ids" {
  description = "Cloudflare Access application IDs for foundation control-plane apps"
  value       = { for k, app in cloudflare_zero_trust_access_application.apps : k => app.id }
}

output "access_application_auds" {
  description = "Cloudflare Access application AUD tags for secondary JWT verification"
  value       = { for k, app in cloudflare_zero_trust_access_application.apps : k => app.aud }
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
