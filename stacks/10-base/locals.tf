locals {
  facts           = yamldecode(file("${path.module}/../../facts.yaml"))
  names           = jsondecode(file("${path.module}/../../names.json"))
  domain          = local.facts.domain
  internal_domain = "in.${local.domain}"
  dokploy_port    = local.facts.machines.dokploy00.control_port

  # Net-new control-plane routes (excludes L1 rescue hostnames and active infra2 subdomains).
  control_plane_routes = {
    dokploy_ui = {
      hostname = "dokploy.${local.domain}"
      service  = "http://dokploy00.${local.internal_domain}:${local.dokploy_port}"
    }
    dokploy_tcp = {
      hostname = "dokploy-tcp.${local.domain}"
      service  = "tcp://dokploy00.${local.internal_domain}:${local.dokploy_port}"
    }
    dokploy_staging = {
      hostname = "dokploy-staging.${local.domain}"
      service  = "http://ubuntu100.${local.internal_domain}:${local.dokploy_port}"
    }
    dokploy_staging_tcp = {
      hostname = "dokploy-staging-tcp.${local.domain}"
      service  = "tcp://ubuntu100.${local.internal_domain}:${local.dokploy_port}"
    }
    bao = {
      hostname = "bao.${local.domain}"
      service  = "http://${local.names.shared.bao.internal_host}:${local.names.shared.bao.port}"
    }
    ssh_bot = {
      hostname = "ssh-bot.${local.domain}"
      service  = "ssh://ubuntu102.${local.internal_domain}:22"
    }
  }

  # Headless CI Access TCP endpoints (separate Service Auth from browser apps).
  tcp_access_apps = {
    dokploy_tcp = {
      name                = "Infra3 Dokploy Prod TCP"
      hostname            = "dokploy-tcp.${local.domain}"
      allow_ci_staging    = false
      allow_ci_production = true
    }
    dokploy_staging_tcp = {
      name                = "Infra3 Dokploy Staging TCP"
      hostname            = "dokploy-staging-tcp.${local.domain}"
      allow_ci_staging    = true
      allow_ci_production = true
    }
  }

  # Candidate public routes derived strictly from names.json; enabled only via var.enabled_public_route_keys.
  candidate_shared_routes = {
    for k, s in local.names.shared : k => {
      hostname = "${s.public_label}.${local.domain}"
      service  = "https://${s.at}.${local.internal_domain}:443"
    } if s.public_label != null
  }

  candidate_app_routes = {
    for k, inst in local.names.instances : k => {
      hostname = inst.domain
      service  = "https://${inst.machine}.${local.internal_domain}:443"
    } if inst.domain != null && !try(local.facts.machines[inst.machine].external, false)
  }

  all_candidate_routes = merge(local.candidate_shared_routes, local.candidate_app_routes)

  enabled_opt_in_routes = {
    for k, r in local.all_candidate_routes : k => r if contains(var.enabled_public_route_keys, k)
  }

  managed_routes = merge(local.control_plane_routes, local.enabled_opt_in_routes)

  # Only create DNS CNAMEs in the primary zone; external zones stay separate.
  zone_cnames = {
    for k, r in local.managed_routes : k => r
    if endswith(r.hostname, ".${local.domain}")
  }

  # Persistent Docker Swarm worker hosts derived from facts.yaml.
  remote_dokploy_servers = {
    for name, m in local.facts.machines : name => {
      ip_address  = "${name}.${local.internal_domain}"
      port        = 22
      username    = "zitian"
      description = "Infra3 ${m.tier} host"
      server_type = "deploy"
    } if try(m.docker, false) && try(m.keep, false) && m.tier != "deploy_ctrl" && !try(m.external, false)
  }
}
