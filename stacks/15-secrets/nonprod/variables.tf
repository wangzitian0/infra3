variable "openbao_addr" {
  description = "OpenBao endpoint URL (local forward or https://bao.<domain>)."
  type        = string
}

variable "vault_role_id" {
  description = "Role ID for the scoped infra3-ci-nonprod AppRole."
  type        = string
  sensitive   = true
  default     = ""
}

variable "vault_secret_id" {
  description = "Secret ID for the scoped infra3-ci-nonprod AppRole."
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
