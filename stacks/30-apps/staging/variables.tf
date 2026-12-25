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
}
