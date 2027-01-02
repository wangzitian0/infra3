variable "manage_deploy_ssh_key" {
  description = "When true, generate an ED25519 deploy SSH keypair and register it in Dokploy."
  type        = bool
  default     = false
}

variable "deploy_ssh_key_name" {
  description = "Name of the managed Dokploy deploy SSH key."
  type        = string
  default     = "infra3-dokploy-deploy"
}

variable "remote_servers" {
  description = "Remote Swarm nodes registered in Dokploy (map key is the server name)."
  type = map(object({
    ip_address  = string
    port        = optional(number, 22)
    username    = optional(string, "zitian")
    description = optional(string, "")
    server_type = optional(string, "deploy")
  }))
  default = {}
}

variable "force_destroy_projects" {
  description = "Allow destroying Dokploy projects that still hold services (intended for disposable probes/staging)."
  type        = bool
  default     = false
}

variable "app_environment" {
  description = "When set (staging, production, or preview), derive app compose stacks from names.json and services/*/compose.yaml."
  type        = string
  default     = null

  validation {
    condition     = var.app_environment == null || contains(["staging", "production", "preview"], var.app_environment)
    error_message = "app_environment must be null, staging, production, or preview."
  }
}

variable "openbao_addr" {
  description = "Internal or Access-protected OpenBao endpoint URL for derived app stacks."
  type        = string
  default     = ""
}

variable "approle_credentials" {
  description = "Map of app name => { role_id, secret_id } for derived app stack OpenBao AppRoles."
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

variable "server_ids" {
  description = "Map of machine name => registered Dokploy server ID for remote app environments."
  type        = map(string)
  default     = {}
}

variable "app_overrides" {
  description = "Optional per-app candidate version and sha256 digest overrides for non-production app environments."
  type = map(object({
    version = optional(string, "")
    digest  = optional(string, "")
  }))
  default = {}
}

variable "compose_stacks" {
  description = "Compose stacks managed through the single Dokploy provider encapsulation."
  type = map(object({
    project_name        = string
    project_description = optional(string, "")
    app                 = string
    env                 = string
    version             = string
    compose_file        = string
    inline_configs      = optional(map(string), {})
    image_overrides     = optional(map(string), {})
    server_id           = optional(string)
    deploy_on_change    = optional(bool, true)
    command             = optional(string) # null: the `up` that Dokploy makes by itself
    sdk_env = optional(object({
      DATABASE_URL                = optional(string)
      REDIS_URL                   = optional(string)
      S3_ENDPOINT                 = optional(string)
      S3_BUCKET                   = optional(string)
      S3_REGION                   = optional(string)
      S3_PUBLIC_ENDPOINT          = optional(string)
      OTEL_EXPORTER_OTLP_ENDPOINT = optional(string)
      OTEL_SERVICE_NAME           = optional(string)
      OPENPANEL_API_URL           = optional(string)
      OPENPANEL_CLIENT_ID         = optional(string)
      OPENPANEL_SCRIPT_URL        = optional(string)
      LLM_API_KEY                 = optional(string)
      LLM_BASE_URL                = optional(string)
      PORT                        = optional(string)
      ENVIRONMENT                 = optional(string)
      SERVICE_VERSION             = optional(string)
      IMAGE_DIGEST                = optional(string)
      RELEASE_ID                  = optional(string)
      INFRA_SERVICE_ID            = optional(string)
      FORWARDED_ALLOW_IPS         = optional(string)
      GITHUB_ACTIONS              = optional(string)

      NEXT_PUBLIC_OTEL_EXPORTER_OTLP_ENDPOINT = optional(string)
    }))
    extra_env = optional(map(string), {})
    domains = optional(map(object({
      host         = string
      service_name = string
      port         = number
      path         = optional(string, "/")
    })), {})
  }))
  default = {}
}
