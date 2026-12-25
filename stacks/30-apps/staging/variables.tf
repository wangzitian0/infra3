variable "openbao_addr" {
  description = "Internal or Access-protected OpenBao endpoint URL."
  type        = string
}

variable "rustfs_role_id" {
  description = "AppRole role_id for infra3-staging-rustfs."
  type        = string
  sensitive   = true
}

variable "rustfs_secret_id" {
  description = "AppRole secret_id for infra3-staging-rustfs."
  type        = string
  sensitive   = true
}

variable "canary_role_id" {
  description = "AppRole role_id for infra3-staging-canary."
  type        = string
  sensitive   = true
}

variable "canary_secret_id" {
  description = "AppRole secret_id for infra3-staging-canary."
  type        = string
  sensitive   = true
}

variable "canary_version" {
  description = "Autonomous release tag vX.Y.Z for canary staging."
  type        = string
  default     = "v4.18.4"
}

variable "canary_image_digest" {
  description = "Verified GHCR digest for canary_version."
  type        = string
  default     = "sha256:10ad105ca374b6c6fa9e9022cc7c30c1c2842480c13796ea0fdfd172d5dc1b7a"
}
