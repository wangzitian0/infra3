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
  default     = "v4.18.6"
}

variable "canary_image_digest" {
  description = "Staging candidate sha256 image digest for canary."
  type        = string
  default     = "sha256:4af784dcb4a8ffff07f95534cdaff20cfa9879d53d72189e38a8ea0bb17b292b"
}
