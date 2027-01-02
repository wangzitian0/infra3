output "managed_route_hostnames" {
  description = "Tunnel ingress hostnames currently managed by stacks/10-base."
  value       = { for k, r in local.managed_routes : k => r.hostname }
}

output "browser_access_domains" {
  description = "L4/L5 route hostnames protected by Cloudflare Access in stacks/10-base."
  value       = { for k, app in cloudflare_zero_trust_access_application.browser_endpoints : k => app.domain }
}

output "watchdog_service_token_client_id" {
  description = "Client ID of the read-only out-of-band Watchdog Access service token."
  value       = cloudflare_zero_trust_access_service_token.watchdog.client_id
}

output "watchdog_service_token_client_secret" {
  description = "Sensitive client secret of the out-of-band Watchdog Access service token (stored in AES-GCM encrypted state)."
  value       = cloudflare_zero_trust_access_service_token.watchdog.client_secret
  sensitive   = true
}

output "ci_staging_service_token_client_id" {
  description = "Client ID for the staging CI Cloudflare Access service token"
  value       = cloudflare_zero_trust_access_service_token.ci_staging.client_id
}

output "ci_production_service_token_client_id" {
  description = "Client ID for the production CI Cloudflare Access service token"
  value       = cloudflare_zero_trust_access_service_token.ci_production.client_id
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
