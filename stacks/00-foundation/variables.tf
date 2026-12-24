variable "pve_api_endpoint" {
  type        = string
  sensitive   = true
  description = "PVE hypervisor API endpoint URL (root or /api2/json suffix accepted)"
}

variable "pve_api_token" {
  type        = string
  sensitive   = true
  description = "Pool-scoped PVE API token in <user>@<realm>!<tokenid>=<secret> format"
}

variable "pve_insecure_tls" {
  type        = bool
  default     = true
  description = "Allow PVE self-signed TLS certificate over private LAN management access"
}

variable "pve_node_name" {
  type        = string
  description = "Target PVE hypervisor node name"
}

variable "pve_pool_id" {
  type        = string
  default     = "infra3"
  description = "PVE resource pool holding the six managed VMs"
}

variable "pve_datastore_id" {
  type        = string
  default     = "local-lvm"
  description = "PVE thin-pool datastore for cloned VM disks"
}

variable "pve_template_vm_id" {
  type        = number
  default     = 9000
  description = "Base Ubuntu 24.04 cloud-init VM template ID"
}

variable "operator_lan_ip" {
  type        = string
  description = "Static LAN IPv4 of the out-of-pool L2 operator workstation"
}

variable "lan_gateway_ip" {
  type        = string
  description = "Home LAN default gateway IPv4 for the pool gateway outer NIC"
}

variable "vm_default_user" {
  type        = string
  default     = "zitian"
  description = "Default cloud-init login user injected into cloned VMs"
}

variable "ssh_authorized_keys" {
  type        = list(string)
  sensitive   = true
  description = "Operator SSH public keys injected via cloud-init"
}

variable "upstream_dns_servers" {
  type        = list(string)
  default     = []
  description = "Optional override for gateway00 upstream DNS servers"
}

variable "cloudflare_api_token" {
  type        = string
  sensitive   = true
  description = "Scoped Cloudflare API token for Tunnel and Access management"
}

variable "cloudflare_account_id" {
  type        = string
  sensitive   = true
  description = "Cloudflare account ID hosting Zero Trust Tunnel and Access"
}

variable "owner_email" {
  type        = string
  sensitive   = true
  description = "Owner human email allowed through non-rescue Access applications"
}

variable "ai_email" {
  type        = string
  sensitive   = true
  description = "AI operator email allowed through non-rescue Access applications"
}
