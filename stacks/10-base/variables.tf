variable "cloudflare_api_token" {
  description = "Cloudflare API token managing Tunnel ingress, Access apps, and non-rescue DNS records."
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

variable "cloudflare_zone_ids" {
  description = "Additional root-domain -> Cloudflare zone ID mappings (e.g. truealpha.club)."
  type        = map(string)
  sensitive   = true
  default     = {}
}

variable "owner_email" {
  description = "Owner login email authorized for human-gated Cloudflare Access applications."
  type        = string
  sensitive   = true
  default     = ""
}

variable "ai_email" {
  description = "AI custodian login email authorized for human-gated Cloudflare Access applications."
  type        = string
  sensitive   = true
  default     = ""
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
  description = "Optional extra route keys merged with facts.yaml public_routes."
  type        = set(string)
  default     = []
}

variable "watchdog_config_json" {
  description = "JSON object configuring Feishu app delivery, heartbeat/status tokens, and Resend fallback for the out-of-band watchdog. Empty: watchdog script is not deployed."
  type        = string
  sensitive   = true
  default     = ""
}
