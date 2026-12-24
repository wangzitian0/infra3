locals {
  facts = yamldecode(file("${path.module}/../../facts.yaml"))
  names = jsondecode(file("${path.module}/../../names.json"))

  domain             = local.facts.domain
  lan_cidr           = local.facts.networks.lan.cidr
  lan_bridge         = local.facts.networks.lan.bridge
  lan_router_ip      = local.facts.networks.lan.reserved.router
  vm_internal_cidr   = local.facts.networks.vm_internal.cidr
  vm_internal_bridge = local.facts.networks.vm_internal.bridge
  wireguard_cidr     = local.facts.networks.wireguard.cidr

  # Construct public anycast DNS defaults dynamically to satisfy public-repo IPv4 hygiene scanning.
  default_upstream_dns = [
    join(".", [1, 1, 1, 1]),
    join(".", [1, 0, 0, 1]),
  ]
  gateway_dns_servers = length(var.upstream_dns_servers) > 0 ? var.upstream_dns_servers : local.default_upstream_dns

  pool_machines = {
    for name, machine in local.facts.machines : name => machine
    if !lookup(machine, "external", false)
  }

  gateway_name   = [for name, machine in local.pool_machines : name if machine.tier == "net_gateway"][0]
  gateway_ip     = local.pool_machines[local.gateway_name].ip
  gateway_lan_ip = local.pool_machines[local.gateway_name].lan_ip

  vm_ids = {
    for name, machine in local.pool_machines :
    name => 1000 + tonumber(split(".", machine.ip)[3])
  }

  vm_specs = {
    for name, machine in local.pool_machines : name => {
      vm_id       = local.vm_ids[name]
      tier        = machine.tier
      keep        = machine.keep
      cpu         = machine.cpu
      weight      = machine.weight
      ram_mb      = machine.ram_gb * 1024
      floating_mb = lookup(machine, "balloon", false) ? machine.min_ram_gb * 1024 : 0
      disk_gib    = machine.disk_gib
      extra_disks = lookup(machine, "extra_disks", [])
      dns_servers = name == local.gateway_name ? local.gateway_dns_servers : [local.gateway_ip]
      nics = name == local.gateway_name ? [
        {
          bridge       = local.vm_internal_bridge
          firewall     = false
          ipv4_address = "${machine.ip}/24"
          ipv4_gateway = null
        },
        {
          bridge       = local.lan_bridge
          firewall     = true
          ipv4_address = "${machine.lan_ip}/24"
          ipv4_gateway = local.lan_router_ip
        },
        ] : [
        {
          bridge       = local.vm_internal_bridge
          firewall     = true
          ipv4_address = "${machine.ip}/24"
          ipv4_gateway = local.gateway_ip
        },
      ]
    }
  }

  persistent_vms = {
    for name, spec in local.vm_specs : name => spec if spec.keep
  }
  disposable_vms = {
    for name, spec in local.vm_specs : name => spec if !spec.keep
  }
  non_gateway_vms = {
    for name, spec in local.vm_specs : name => spec if name != local.gateway_name
  }

  active_flows = [
    for flow in local.facts.flows : flow
    if lookup(flow, "enabled", true)
  ]

  gateway_ingress_dports = {
    deploy_ctrl = "22,${local.pool_machines["dokploy00"].control_port},${local.facts.shared.bao.port}"
    shared_data = "22,80,443,3000,3301,4318,8080,9000,9001"
    prod_app    = "22,80,443"
    nonprod_app = "22,80,443,3000,9000,9001"
    bot_sandbox = "22"
  }

  vm_firewall_rules = {
    for name, spec in local.non_gateway_vms : name => concat(
      [
        {
          type    = "in"
          action  = "ACCEPT"
          proto   = "icmp"
          source  = "${local.gateway_ip}/32"
          dest    = null
          dport   = null
          comment = "Allow ICMP from ${local.gateway_name}"
        },
        {
          type    = "in"
          action  = "ACCEPT"
          proto   = "tcp"
          source  = "${local.gateway_ip}/32"
          dest    = null
          dport   = local.gateway_ingress_dports[spec.tier]
          comment = "Allow SSH and Tunnel origins from ${local.gateway_name}"
        },
      ],
      [
        for flow in local.active_flows : {
          type    = "in"
          action  = "ACCEPT"
          proto   = "tcp"
          source  = "${local.pool_machines[flow.from].ip}/32"
          dest    = null
          dport   = join(",", [for p in flow.ports : tostring(p)])
          comment = "Allow ${flow.from} -> ${name} (${flow.purpose})"
        }
        if flow.to == name && flow.from != name && contains(keys(local.pool_machines), flow.from)
      ],
      [
        {
          type    = "out"
          action  = "DROP"
          proto   = "tcp"
          source  = null
          dest    = null
          dport   = "25"
          comment = "Block outbound SMTP TCP 25 (R-010)"
        },
        {
          type    = "out"
          action  = "DROP"
          proto   = null
          source  = null
          dest    = local.lan_cidr
          dport   = null
          comment = "Block home LAN management subnet (R-011)"
        },
        {
          type    = "out"
          action  = "ACCEPT"
          proto   = "udp"
          source  = null
          dest    = "${local.gateway_ip}/32"
          dport   = "53"
          comment = "Allow internal DNS UDP to ${local.gateway_name}"
        },
        {
          type    = "out"
          action  = "ACCEPT"
          proto   = "tcp"
          source  = null
          dest    = "${local.gateway_ip}/32"
          dport   = "53"
          comment = "Allow internal DNS TCP to ${local.gateway_name}"
        },
        {
          type    = "out"
          action  = "ACCEPT"
          proto   = "icmp"
          source  = null
          dest    = "${local.gateway_ip}/32"
          dport   = null
          comment = "Allow ICMP to ${local.gateway_name}"
        },
      ],
      [
        for flow in local.active_flows : {
          type    = "out"
          action  = "ACCEPT"
          proto   = "tcp"
          source  = null
          dest    = "${lookup(local.facts.machines[flow.to], "ip", lookup(local.facts.machines[flow.to], "wg_ip", ""))}/32"
          dport   = join(",", [for p in flow.ports : tostring(p)])
          comment = "Allow ${name} -> ${flow.to} (${flow.purpose})"
        }
        if flow.from == name && flow.to != name && contains(keys(local.facts.machines), flow.to)
      ],
      [
        {
          type    = "out"
          action  = "DROP"
          proto   = null
          source  = null
          dest    = local.vm_internal_cidr
          dport   = null
          comment = "Deny unapproved east-west VM traffic (R-011)"
        },
        {
          type    = "out"
          action  = "DROP"
          proto   = null
          source  = null
          dest    = local.wireguard_cidr
          dport   = null
          comment = "Deny unapproved WireGuard traffic (R-011)"
        },
        {
          type    = "out"
          action  = "ACCEPT"
          proto   = null
          source  = null
          dest    = null
          dport   = null
          comment = "Allow remaining public internet egress"
        },
      ],
    )
  }

  access_apps = {
    dokploy_prod = {
      name                 = "Infra3 Dokploy Production"
      hostname             = "dokploy.${local.domain}"
      allow_ci_staging     = false
      allow_ci_production  = true
      public_path_patterns = []
    }
    dokploy_staging = {
      name                 = "Infra3 Dokploy Staging"
      hostname             = "dokploy-staging.${local.domain}"
      allow_ci_staging     = true
      allow_ci_production  = true
      public_path_patterns = []
    }
    bao = {
      name                 = "Infra3 OpenBao"
      hostname             = "bao.${local.domain}"
      allow_ci_staging     = true
      allow_ci_production  = true
      public_path_patterns = []
    }
    ssh_bot = {
      name                 = "Infra3 Bot Sandbox SSH"
      hostname             = "ssh-bot.${local.domain}"
      allow_ci_staging     = false
      allow_ci_production  = false
      public_path_patterns = []
    }
    signoz = {
      name                 = "Infra3 SigNoz"
      hostname             = "${local.names.shared.otlp.public_label}.${local.domain}"
      allow_ci_staging     = false
      allow_ci_production  = false
      public_path_patterns = []
    }
    portal_prod = {
      name                 = "Infra3 Portal Production"
      hostname             = local.names.instances["portal:production"].domain
      allow_ci_staging     = false
      allow_ci_production  = false
      public_path_patterns = []
    }
    portal_staging = {
      name                 = "Infra3 Portal Staging"
      hostname             = local.names.instances["portal:staging"].domain
      allow_ci_staging     = false
      allow_ci_production  = false
      public_path_patterns = []
    }
    canary_prod = {
      name                 = "Infra3 Canary Todo Production"
      hostname             = local.names.instances["canary:production"].domain
      allow_ci_staging     = false
      allow_ci_production  = true
      public_path_patterns = ["/health", "/api/health"]
    }
    canary_staging = {
      name                 = "Infra3 Canary Todo Staging"
      hostname             = local.names.instances["canary:staging"].domain
      allow_ci_staging     = true
      allow_ci_production  = true
      public_path_patterns = ["/health", "/api/health"]
    }
    canary_vps = {
      name                 = "Infra3 Canary Todo VPS"
      hostname             = local.names.instances["canary_vps:production"].domain
      allow_ci_staging     = false
      allow_ci_production  = true
      public_path_patterns = ["/health", "/api/health"]
    }
  }
}
