variable "openbao_addr" {
  description = "OpenBao endpoint URL (local forward or https://bao.<domain>)."
  type        = string
}

variable "openbao_token" {
  description = "Scoped admin token for 15-secrets/prod (leave empty to use VAULT_TOKEN env)."
  type        = string
  sensitive   = true
  default     = ""
}

variable "cf_access_client_id" {
  description = "Optional Cloudflare Access client ID when reaching OpenBao over HTTPS."
  type        = string
  sensitive   = true
  default     = ""
}

variable "cf_access_client_secret" {
  description = "Optional Cloudflare Access client secret when reaching OpenBao over HTTPS."
  type        = string
  sensitive   = true
  default     = ""
}

variable "adopt_existing_staging_roles" {
  description = "Adopt pre-existing infra3-staging-* policies and AppRoles into prod state without recreating role IDs (set false on fresh bare-metal OpenBao bootstrap)."
  type        = bool
  default     = true
}
