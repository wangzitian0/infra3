locals {
  all_vm_ids = merge(
    { for name, vm in proxmox_virtual_environment_vm.persistent : name => vm.vm_id },
    { for name, vm in proxmox_virtual_environment_vm.disposable : name => vm.vm_id },
  )
}

resource "proxmox_virtual_environment_firewall_options" "vm" {
  for_each = local.vm_specs

  node_name     = var.pve_node_name
  vm_id         = local.all_vm_ids[each.key]
  enabled       = true
  dhcp          = false
  ipfilter      = each.key == local.gateway_name ? false : true
  macfilter     = true
  ndp           = false
  radv          = false
  input_policy  = "DROP"
  output_policy = each.key == local.gateway_name ? "ACCEPT" : "DROP"
}

resource "proxmox_virtual_environment_firewall_ipset" "vm_net0" {
  for_each = local.non_gateway_vms

  node_name = var.pve_node_name
  vm_id     = local.all_vm_ids[each.key]
  name      = "ipfilter-net0"
  comment   = "Anti-spoofing IP filter for ${each.key} internal NIC"

  cidr {
    name    = "${local.pool_machines[each.key].ip}/32"
    comment = "${each.key} internal IPv4"
  }
}

resource "proxmox_virtual_environment_firewall_ipset" "gateway_net1" {
  node_name = var.pve_node_name
  vm_id     = local.all_vm_ids[local.gateway_name]
  name      = "ipfilter-net1"
  comment   = "Anti-spoofing IP filter for ${local.gateway_name} outer LAN NIC"

  cidr {
    name    = "${local.gateway_lan_ip}/32"
    comment = "${local.gateway_name} outer LAN IPv4"
  }
}

resource "proxmox_virtual_environment_firewall_rules" "gateway" {
  node_name = var.pve_node_name
  vm_id     = local.all_vm_ids[local.gateway_name]

  rule {
    type    = "in"
    action  = "ACCEPT"
    iface   = "net1"
    source  = "${var.operator_lan_ip}/32"
    comment = "Allow L2 operator workstation SSH and routed pool traffic"
  }

  rule {
    type    = "out"
    action  = "DROP"
    iface   = "net1"
    proto   = "tcp"
    dport   = "25"
    comment = "Block outbound SMTP TCP 25 (R-010)"
  }

  rule {
    type    = "out"
    action  = "DROP"
    iface   = "net1"
    dest    = local.lan_cidr
    comment = "Block gateway and NATed VMs from home LAN management subnet (R-011)"
  }
}

resource "proxmox_virtual_environment_firewall_rules" "vm" {
  for_each = local.non_gateway_vms

  node_name = var.pve_node_name
  vm_id     = local.all_vm_ids[each.key]

  dynamic "rule" {
    for_each = local.vm_firewall_rules[each.key]
    content {
      type    = rule.value.type
      action  = rule.value.action
      proto   = rule.value.proto
      source  = rule.value.source
      dest    = rule.value.dest
      dport   = rule.value.dport
      comment = rule.value.comment
    }
  }
}
