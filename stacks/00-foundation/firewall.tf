locals {
  all_vm_ids = merge(
    { for name, vm in proxmox_virtual_environment_vm.persistent : name => vm.vm_id },
    { for name, vm in proxmox_virtual_environment_vm.disposable : name => vm.vm_id },
  )
  persistent_non_gateway_vms = {
    for k, v in local.persistent_vms : k => v if k != local.gateway_name
  }
  disposable_non_gateway_vms = {
    for k, v in local.disposable_vms : k => v if k != local.gateway_name
  }
}

moved {
  from = proxmox_virtual_environment_firewall_options.vm["dokploy00"]
  to   = proxmox_virtual_environment_firewall_options.persistent["dokploy00"]
}

moved {
  from = proxmox_virtual_environment_firewall_options.vm["data00"]
  to   = proxmox_virtual_environment_firewall_options.persistent["data00"]
}

moved {
  from = proxmox_virtual_environment_firewall_options.vm["prod00"]
  to   = proxmox_virtual_environment_firewall_options.persistent["prod00"]
}

moved {
  from = proxmox_virtual_environment_firewall_options.vm["gateway00"]
  to   = proxmox_virtual_environment_firewall_options.disposable["gateway00"]
}

moved {
  from = proxmox_virtual_environment_firewall_options.vm["ubuntu100"]
  to   = proxmox_virtual_environment_firewall_options.disposable["ubuntu100"]
}

moved {
  from = proxmox_virtual_environment_firewall_options.vm["ubuntu102"]
  to   = proxmox_virtual_environment_firewall_options.disposable["ubuntu102"]
}

moved {
  from = proxmox_virtual_environment_firewall_ipset.vm_net0["dokploy00"]
  to   = proxmox_virtual_environment_firewall_ipset.persistent_net0["dokploy00"]
}

moved {
  from = proxmox_virtual_environment_firewall_ipset.vm_net0["data00"]
  to   = proxmox_virtual_environment_firewall_ipset.persistent_net0["data00"]
}

moved {
  from = proxmox_virtual_environment_firewall_ipset.vm_net0["prod00"]
  to   = proxmox_virtual_environment_firewall_ipset.persistent_net0["prod00"]
}

moved {
  from = proxmox_virtual_environment_firewall_ipset.vm_net0["ubuntu100"]
  to   = proxmox_virtual_environment_firewall_ipset.disposable_net0["ubuntu100"]
}

moved {
  from = proxmox_virtual_environment_firewall_ipset.vm_net0["ubuntu102"]
  to   = proxmox_virtual_environment_firewall_ipset.disposable_net0["ubuntu102"]
}

moved {
  from = proxmox_virtual_environment_firewall_rules.vm["dokploy00"]
  to   = proxmox_virtual_environment_firewall_rules.persistent["dokploy00"]
}

moved {
  from = proxmox_virtual_environment_firewall_rules.vm["data00"]
  to   = proxmox_virtual_environment_firewall_rules.persistent["data00"]
}

moved {
  from = proxmox_virtual_environment_firewall_rules.vm["prod00"]
  to   = proxmox_virtual_environment_firewall_rules.persistent["prod00"]
}

moved {
  from = proxmox_virtual_environment_firewall_rules.vm["ubuntu100"]
  to   = proxmox_virtual_environment_firewall_rules.disposable["ubuntu100"]
}

moved {
  from = proxmox_virtual_environment_firewall_rules.vm["ubuntu102"]
  to   = proxmox_virtual_environment_firewall_rules.disposable["ubuntu102"]
}

resource "proxmox_virtual_environment_firewall_options" "persistent" {
  for_each = local.persistent_vms

  node_name     = var.pve_node_name
  vm_id         = proxmox_virtual_environment_vm.persistent[each.key].vm_id
  enabled       = true
  dhcp          = false
  ipfilter      = true
  macfilter     = true
  ndp           = false
  radv          = false
  input_policy  = "DROP"
  output_policy = "DROP"

  depends_on = [
    proxmox_virtual_environment_firewall_ipset.persistent_net0,
    proxmox_virtual_environment_firewall_rules.persistent,
  ]
}

resource "proxmox_virtual_environment_firewall_options" "disposable" {
  for_each = local.disposable_vms

  node_name     = var.pve_node_name
  vm_id         = proxmox_virtual_environment_vm.disposable[each.key].vm_id
  enabled       = true
  dhcp          = false
  ipfilter      = each.key == local.gateway_name ? false : true
  macfilter     = true
  ndp           = false
  radv          = false
  input_policy  = "DROP"
  output_policy = each.key == local.gateway_name ? "ACCEPT" : "DROP"

  lifecycle {
    replace_triggered_by = [proxmox_virtual_environment_vm.disposable[each.key]]
  }

  depends_on = [
    proxmox_virtual_environment_firewall_ipset.disposable_net0,
    proxmox_virtual_environment_firewall_ipset.gateway_net1,
    proxmox_virtual_environment_firewall_rules.disposable,
    proxmox_virtual_environment_firewall_rules.gateway,
  ]
}

resource "proxmox_virtual_environment_firewall_ipset" "persistent_net0" {
  for_each = local.persistent_non_gateway_vms

  node_name = var.pve_node_name
  vm_id     = proxmox_virtual_environment_vm.persistent[each.key].vm_id
  name      = "ipfilter-net0"
  comment   = "Anti-spoofing IP filter for ${each.key} internal NIC"

  cidr {
    name    = local.pool_machines[each.key].ip
    comment = "${each.key} internal IPv4"
  }
}

resource "proxmox_virtual_environment_firewall_ipset" "disposable_net0" {
  for_each = local.disposable_non_gateway_vms

  node_name = var.pve_node_name
  vm_id     = proxmox_virtual_environment_vm.disposable[each.key].vm_id
  name      = "ipfilter-net0"
  comment   = "Anti-spoofing IP filter for ${each.key} internal NIC"

  cidr {
    name    = local.pool_machines[each.key].ip
    comment = "${each.key} internal IPv4"
  }

  lifecycle {
    replace_triggered_by = [proxmox_virtual_environment_vm.disposable[each.key]]
  }
}

resource "proxmox_virtual_environment_firewall_ipset" "gateway_net1" {
  node_name = var.pve_node_name
  vm_id     = proxmox_virtual_environment_vm.disposable["gateway00"].vm_id
  name      = "ipfilter-net1"
  comment   = "Anti-spoofing IP filter for ${local.gateway_name} outer LAN NIC"

  cidr {
    name    = local.gateway_lan_ip
    comment = "${local.gateway_name} outer LAN IPv4"
  }

  lifecycle {
    replace_triggered_by = [proxmox_virtual_environment_vm.disposable["gateway00"]]
  }
}

resource "proxmox_virtual_environment_firewall_rules" "gateway" {
  node_name = var.pve_node_name
  vm_id     = proxmox_virtual_environment_vm.disposable["gateway00"].vm_id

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

  lifecycle {
    replace_triggered_by = [proxmox_virtual_environment_vm.disposable["gateway00"]]
  }
}

resource "proxmox_virtual_environment_firewall_rules" "persistent" {
  for_each = local.persistent_non_gateway_vms

  node_name = var.pve_node_name
  vm_id     = proxmox_virtual_environment_vm.persistent[each.key].vm_id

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

resource "proxmox_virtual_environment_firewall_rules" "disposable" {
  for_each = local.disposable_non_gateway_vms

  node_name = var.pve_node_name
  vm_id     = proxmox_virtual_environment_vm.disposable[each.key].vm_id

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

  lifecycle {
    replace_triggered_by = [proxmox_virtual_environment_vm.disposable[each.key]]
  }
}
