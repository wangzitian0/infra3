terraform {
  required_version = ">= 1.11.0"

  required_providers {
    dokploy = {
      source  = "registry.terraform.io/dokploy/dokploy"
      version = ">= 0.1.0, < 0.2.0"
    }
    tls = {
      source  = "hashicorp/tls"
      version = ">= 4.0.0, < 5.0.0"
    }
  }
}

# Reads DOKPLOY_URL and DOKPLOY_API_KEY from the environment (typically via cloudflared access tcp).
provider "dokploy" {}
