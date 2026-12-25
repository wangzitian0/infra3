variable "data00_server_id" {
  description = "Registered server ID for data00 from stacks/10-base/nodes."
  type        = string
}

variable "signoz_jwt_secret" {
  description = "Tokenizer JWT secret for SigNoz web UI."
  type        = string
  sensitive   = true
}

variable "analytics_pg_password" {
  description = "PostgreSQL password for OpenPanel."
  type        = string
  sensitive   = true
}

variable "analytics_redis_password" {
  description = "Redis password for OpenPanel."
  type        = string
  sensitive   = true
}

variable "analytics_cookie_secret" {
  description = "Cookie signing secret for OpenPanel."
  type        = string
  sensitive   = true
}
