variable "cloudflare_api_token" {
  description = "Cloudflare API token managing Tunnel ingress, Access TCP apps, and non-rescue DNS records."
  type        = string
  sensitive   = true
}

variable "cloudflare_account_id" {
  description = "Cloudflare account ID."
  type        = string
  sensitive   = true
}

variable "cloudflare_zone_id" {
  description = "Cloudflare zone ID for the primary domain in facts.yaml."
  type        = string
  sensitive   = true
}

variable "gateway00_tunnel_id" {
  description = "Tunnel ID output from stacks/00-foundation."
  type        = string
}

variable "ci_staging_service_token_id" {
  description = "Cloudflare Access service token ID for infra3-ci-staging (from stacks/00-foundation)."
  type        = string
}

variable "ci_production_service_token_id" {
  description = "Cloudflare Access service token ID for infra3-ci-production (from stacks/00-foundation)."
  type        = string
}

variable "enabled_public_route_keys" {
  description = "Explicit opt-in keys from names.json (e.g. 'canary:staging', 'otlp') to expose through the gateway00 Tunnel without disturbing live infra2 subdomains."
  type        = set(string)
  default     = []
}

variable "register_dokploy_servers" {
  description = "Register remote Swarm nodes (data00, prod00) in Dokploy via modules/stack once DOKPLOY_URL and DOKPLOY_API_KEY are set."
  type        = bool
  default     = false
}
