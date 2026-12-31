locals {
  facts           = yamldecode(file("${path.module}/../../facts.yaml"))
  names           = jsondecode(file("${path.module}/../../names.json"))
  domain          = local.facts.domain
  domain_alias    = local.facts.domain_alias
  internal_domain = "in.${local.domain}"
  dokploy_port    = local.facts.machines.dokploy00.control_port

  zone_id_by_domain = merge(
    { (local.domain) = var.cloudflare_zone_id },
    { (local.domain_alias) = data.cloudflare_zone.alias.zone_id },
    var.cloudflare_zone_ids,
  )

  # Net-new control-plane routes (excludes L1 rescue hostnames and active infra2 subdomains).
  primary_control_plane_routes = {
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
    # Answered by the tunnel connector at home itself: proves that home is up, exposes no service.
    home_health = {
      hostname = "home-health.${local.domain}"
      service  = "http_status:200"
    }
    ssh_bot = {
      hostname = "ssh-bot.${local.domain}"
      service  = "ssh://ubuntu102.${local.internal_domain}:22"
    }
  }

  # Each Access application's hostnames, as the account reports them now.
  access_app_hosts = [
    for app in data.cloudflare_zero_trust_access_applications.all.result :
    compact(concat([app.domain], try([for d in app.destinations : d.uri], [])))
  ]

  # The control plane under the second zone. This stack creates the Access gate of a TCP name itself.
  # Every other name is routed only when the one Access app that lists its first-zone name lists it
  # too (stacks/00-foundation adds it), so both names share one gate. A separate path-scoped app on a
  # second-zone name would still take precedence there, and nothing checks for one.
  # home-health has no gate and stays out.
  alias_control_plane_routes = {
    for k, r in local.primary_control_plane_routes : "${k}_alias" => {
      hostname = replace(r.hostname, ".${local.domain}", ".${local.domain_alias}")
      service  = r.service
    }
    if contains(keys(local.tcp_access_apps), k) || anytrue([
      for hosts in local.access_app_hosts :
      contains(hosts, r.hostname) &&
      contains(hosts, replace(r.hostname, ".${local.domain}", ".${local.domain_alias}"))
    ])
  }

  control_plane_routes = merge(local.primary_control_plane_routes, local.alias_control_plane_routes)

  # Headless CI Access TCP endpoints (separate Service Auth from browser apps).
  tcp_access_apps = {
    dokploy_tcp = {
      name                = "Infra3 Dokploy Prod TCP"
      hostname            = "dokploy-tcp.${local.domain}"
      alias_hostname      = "dokploy-tcp.${local.domain_alias}"
      allow_ci_staging    = false
      allow_ci_production = true
    }
    dokploy_staging_tcp = {
      name                = "Infra3 Dokploy Staging TCP"
      hostname            = "dokploy-staging-tcp.${local.domain}"
      alias_hostname      = "dokploy-staging-tcp.${local.domain_alias}"
      allow_ci_staging    = true
      allow_ci_production = true
    }
  }

  # Candidate public routes derived strictly from names.json; enabled via facts.yaml public_routes (+ var.enabled_public_route_keys).
  # allow_ci_staging: the staging acceptance run reads the shared monitoring store through `otlp`.
  candidate_shared_routes = merge(
    {
      for k, s in local.names.shared : k => {
        name             = "Infra3 Shared ${k}"
        hostname         = s.public_host
        service          = "https://${s.at}.${local.internal_domain}:443"
        access           = lookup(local.facts.shared[k], "access", "human")
        allow_ci_staging = k == "otlp" || k == "analytics"
        environment      = "production"
        health_path      = lookup(local.facts.shared[k], "health_path", "/")
      } if s.public_host != null
    },
    {
      for k, s in local.names.shared : "${k}:ingest" => {
        name             = "Infra3 Shared ${k} ingest"
        hostname         = s.ingest_host
        service          = "https://${s.at}.${local.internal_domain}:443"
        access           = "public"
        allow_ci_staging = false
        environment      = "production"
        health_path      = "/healthcheck"
      } if try(s.ingest_host, null) != null
    },
  )

  candidate_app_routes = {
    for k, inst in local.names.instances : k => {
      name             = "Infra3 App ${inst.app} (${inst.env})"
      hostname         = inst.domain
      service          = "https://${inst.machine}.${local.internal_domain}:443"
      access           = inst.env == "staging" ? "human" : lookup(local.facts.apps[inst.app], "access", "human")
      allow_ci_staging = inst.env == "staging"
      environment      = inst.env
      health_path      = lookup(local.facts.apps[inst.app], "health_path", "/health")
    } if inst.domain != null && !try(local.facts.machines[inst.machine].external, false)
  }

  all_candidate_routes = merge(local.candidate_shared_routes, local.candidate_app_routes)

  active_public_route_keys = toset(concat(
    [for k in try(local.facts.public_routes, []) : tostring(k)],
    tolist(var.enabled_public_route_keys),
  ))

  enabled_opt_in_routes = {
    for k, r in local.all_candidate_routes : k => r if contains(local.active_public_route_keys, k)
  }

  # Every non-public L4/L5 route enabled on the Tunnel automatically receives a Cloudflare Access gate (R-008).
  browser_access_apps = {
    for k, r in local.enabled_opt_in_routes : k => r if r.access != "public"
  }

  managed_routes = merge(local.control_plane_routes, local.enabled_opt_in_routes)

  # Match each managed route against configured Cloudflare zones (supports both subdomains and bare root domains like truealpha.club).
  route_zone_matches = {
    for k, r in local.managed_routes : k => [
      for z_dom, z_id in local.zone_id_by_domain : z_id
      if z_id != "" && (r.hostname == z_dom || endswith(r.hostname, ".${z_dom}"))
    ]
  }
}
