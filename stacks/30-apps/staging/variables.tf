variable "openbao_addr" {
  description = "Internal or Access-protected OpenBao endpoint URL."
  type        = string
  default     = ""
}

variable "approle_credentials" {
  description = "Map of app name => { role_id, secret_id } for staging OpenBao AppRoles."
  type = map(object({
    role_id   = string
    secret_id = string
  }))
  sensitive = true
  default   = {}

  validation {
    condition = alltrue([
      for k, v in var.approle_credentials :
      trimspace(v.role_id) != "" && trimspace(v.secret_id) != ""
    ])
    error_message = "Every entry in approle_credentials must provide non-empty role_id and secret_id."
  }
}

variable "canary_version" {
  description = "Staging candidate semver tag for canary (defaults to services/canary/compose.yaml pin)."
  type        = string
  default     = "v4.18.4"
}

variable "canary_image_digest" {
  description = "Staging candidate sha256 image digest for canary."
  type        = string
  default     = "sha256:10ad105ca374b6c6fa9e9022cc7c30c1c2842480c13796ea0fdfd172d5dc1b7a"
}
