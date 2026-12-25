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
}

variable "rustfs_role_id" {
  description = "AppRole role_id for infra3-production-rustfs."
  type        = string
  sensitive   = true
}

variable "rustfs_secret_id" {
  description = "AppRole secret_id for infra3-production-rustfs."
  type        = string
  sensitive   = true
}

variable "canary_role_id" {
  description = "AppRole role_id for infra3-production-canary."
  type        = string
  sensitive   = true
  default     = ""
}

variable "canary_secret_id" {
  description = "AppRole secret_id for infra3-production-canary."
  type        = string
  sensitive   = true
  default     = ""
}
