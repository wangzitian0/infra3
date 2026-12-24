# Persistent pool VMs (keep = true): deletion-protected in both PVE and OpenTofu.
resource "proxmox_virtual_environment_vm" "persistent" {
  for_each = local.persistent_vms

  name                = each.key
  node_name           = var.pve_node_name
  vm_id               = each.value.vm_id
  pool_id             = var.pve_pool_id
  description         = "Managed by infra3 stacks/00-foundation (${each.value.tier})"
  tags                = ["infra3", replace(each.value.tier, "_", "-")]
  on_boot             = true
  started             = true
  protection          = true
  reboot_after_update = false
  boot_order          = ["scsi0"]
  scsi_hardware       = "virtio-scsi-single"
  stop_on_destroy     = true

  clone {
    vm_id        = var.pve_template_vm_id
    full         = true
    datastore_id = var.pve_datastore_id
  }

  agent {
    enabled = true
    timeout = "3m"
    trim    = true
  }

  operating_system {
    type = "l26"
  }

  serial_device {
    device = "socket"
  }

  vga {
    type = "std"
  }

  cpu {
    type  = "host"
    cores = each.value.cpu
    units = each.value.weight
  }

  memory {
    dedicated = each.value.ram_mb
    floating  = each.value.floating_mb
  }

  disk {
    interface    = "scsi0"
    datastore_id = var.pve_datastore_id
    size         = each.value.disk_gib
    iothread     = true
    discard      = "on"
    ssd          = true
    file_format  = "raw"
    backup       = true
  }

  dynamic "disk" {
    for_each = each.value.extra_disks
    content {
      interface    = "scsi${disk.key + 1}"
      datastore_id = var.pve_datastore_id
      size         = disk.value.size_gib
      iothread     = true
      discard      = "on"
      ssd          = true
      file_format  = "raw"
      # Extra data disks (e.g., object storage volume) are backed up out-of-band, not via VM snapshots.
      backup = false
    }
  }

  network_device = [
    for nic in each.value.nics : {
      bridge       = nic.bridge
      disconnected = false
      enabled      = true
      firewall     = nic.firewall
      mac_address  = null
      model        = "virtio"
      mtu          = null
      queues       = null
      rate_limit   = null
      trunks       = null
      vlan_id      = null
    }
  ]

  initialization {
    datastore_id = var.pve_datastore_id
    interface    = "ide2"

    dns {
      domain  = local.domain
      servers = each.value.dns_servers
    }

    dynamic "ip_config" {
      for_each = each.value.nics
      content {
        ipv4 {
          address = ip_config.value.ipv4_address
          gateway = ip_config.value.ipv4_gateway
        }
      }
    }

    user_account {
      username = var.vm_default_user
      keys     = var.ssh_authorized_keys
    }
  }

  # startup is omitted because the pool-scoped token intentionally lacks root Sys.Modify.
  lifecycle {
    prevent_destroy = true
    ignore_changes  = [clone, initialization, startup]
  }
}

# Disposable pool VMs (keep = false): rebuildable from code without deletion lock.
resource "proxmox_virtual_environment_vm" "disposable" {
  for_each = local.disposable_vms

  name            = each.key
  node_name       = var.pve_node_name
  vm_id           = each.value.vm_id
  pool_id         = var.pve_pool_id
  description     = "Managed by infra3 stacks/00-foundation (${each.value.tier})"
  tags            = ["infra3", replace(each.value.tier, "_", "-")]
  on_boot         = true
  started         = true
  protection      = false
  boot_order      = ["scsi0"]
  scsi_hardware   = "virtio-scsi-single"
  stop_on_destroy = true

  clone {
    vm_id        = var.pve_template_vm_id
    full         = true
    datastore_id = var.pve_datastore_id
  }

  agent {
    enabled = true
    timeout = "3m"
    trim    = true
  }

  operating_system {
    type = "l26"
  }

  serial_device {
    device = "socket"
  }

  vga {
    type = "std"
  }

  cpu {
    type  = "host"
    cores = each.value.cpu
    units = each.value.weight
  }

  memory {
    dedicated = each.value.ram_mb
    floating  = each.value.floating_mb
  }

  disk {
    interface    = "scsi0"
    datastore_id = var.pve_datastore_id
    size         = each.value.disk_gib
    iothread     = true
    discard      = "on"
    ssd          = true
    file_format  = "raw"
    backup       = true
  }

  dynamic "disk" {
    for_each = each.value.extra_disks
    content {
      interface    = "scsi${disk.key + 1}"
      datastore_id = var.pve_datastore_id
      size         = disk.value.size_gib
      iothread     = true
      discard      = "on"
      ssd          = true
      file_format  = "raw"
      backup       = false
    }
  }

  network_device = [
    for nic in each.value.nics : {
      bridge       = nic.bridge
      disconnected = false
      enabled      = true
      firewall     = nic.firewall
      mac_address  = null
      model        = "virtio"
      mtu          = null
      queues       = null
      rate_limit   = null
      trunks       = null
      vlan_id      = null
    }
  ]

  initialization {
    datastore_id = var.pve_datastore_id
    interface    = "ide2"

    dns {
      domain  = local.domain
      servers = each.value.dns_servers
    }

    dynamic "ip_config" {
      for_each = each.value.nics
      content {
        ipv4 {
          address = ip_config.value.ipv4_address
          gateway = ip_config.value.ipv4_gateway
        }
      }
    }

    user_account {
      username = var.vm_default_user
      keys     = var.ssh_authorized_keys
    }
  }

  # startup is omitted because the pool-scoped token intentionally lacks root Sys.Modify.
  lifecycle {
    prevent_destroy = false
    ignore_changes  = [clone, initialization, startup]
  }
}
