variable "data00_server_id" {
  description = "Registered server ID for data00 from stacks/10-base/nodes."
  type        = string
}

variable "openbao_addr" {
  description = "Internal OpenBao HTTP endpoint reachable from data00."
  type        = string
  default     = ""
}

variable "portal_role_id" {
  description = "OpenBao AppRole role_id for the L4 platform stack on data00 (infra3-production-portal)."
  type        = string
  sensitive   = true
  default     = ""
}

variable "portal_secret_id" {
  description = "OpenBao AppRole secret_id for the L4 platform stack on data00 (infra3-production-portal)."
  type        = string
  sensitive   = true
  default     = ""
}
