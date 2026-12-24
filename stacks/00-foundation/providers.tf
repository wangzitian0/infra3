provider "proxmox" {
  # PVE token endpoint in secret storage may end with /api2/json; bpg/proxmox expects the root URL.
  endpoint  = "${trimsuffix(trimsuffix(var.pve_api_endpoint, "/"), "/api2/json")}/"
  api_token = var.pve_api_token
  insecure  = var.pve_insecure_tls
}

provider "cloudflare" {
  api_token = var.cloudflare_api_token
}
