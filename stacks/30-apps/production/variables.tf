variable "data00_server_id" {
  description = "Registered server ID for data00 from stacks/10-base/nodes."
  type        = string
}

variable "prod00_server_id" {
  description = "Registered server ID for prod00 from stacks/10-base/nodes."
  type        = string
}

variable "openbao_addr" {
  description = "Internal or Access-protected OpenBao endpoint URL."
  type        = string
  default     = ""
}

variable "approle_credentials" {
  description = "Map of app name => { role_id, secret_id } for production OpenBao AppRoles."
  type = map(object({
    role_id   = string
    secret_id = string
  }))
  sensitive = true
  default   = {}
}
