data "cloudflare_zone" "alias" {
  filter = {
    name = local.domain_alias
  }
}

# Business Cloudflare Tunnel terminated on gateway00.
resource "cloudflare_zero_trust_tunnel_cloudflared" "gateway00" {
  account_id = var.cloudflare_account_id
  name       = "infra3-gateway00"
  config_src = "cloudflare"
}

resource "cloudflare_zero_trust_access_service_token" "ci_staging" {
  account_id = var.cloudflare_account_id
  name       = "infra3-ci-staging"
  duration   = "8760h"
}

resource "cloudflare_zero_trust_access_service_token" "ci_production" {
  account_id = var.cloudflare_account_id
  name       = "infra3-ci-production"
  duration   = "8760h"
}

# The gates of the control plane; L1 rescue Access apps and DNS records stay outside this stack.
resource "cloudflare_zero_trust_access_application" "apps" {
  for_each = local.access_apps

  account_id = var.cloudflare_account_id
  name       = each.value.name
  type       = lookup(each.value, "type", "self_hosted")
  domain     = each.value.hostname

  destinations = [
    {
      type = "public"
      uri  = each.value.hostname
    },
    {
      type = "public"
      uri  = each.value.alias_hostname
    },
  ]

  policies = concat(
    [
      {
        name       = "${each.key}-human-allow"
        decision   = "allow"
        precedence = 1
        include = [
          {
            email = {
              email = var.owner_email
            }
          },
          {
            email = {
              email = var.ai_email
            }
          },
        ]
      },
    ],
    (each.value.allow_ci_staging || each.value.allow_ci_production) ? [
      {
        name       = "${each.key}-ci-service-auth"
        decision   = "non_identity"
        precedence = 2
        include = concat(
          each.value.allow_ci_staging ? [
            {
              service_token = {
                token_id = cloudflare_zero_trust_access_service_token.ci_staging.id
              }
            },
          ] : [],
          each.value.allow_ci_production ? [
            {
              service_token = {
                token_id = cloudflare_zero_trust_access_service_token.ci_production.id
              }
            },
          ] : [],
        )
      },
    ] : [],
  )
}

resource "cloudflare_zero_trust_access_service_token" "watchdog" {
  account_id = var.cloudflare_account_id
  name       = "infra3-watchdog-probe"
  duration   = "8760h"
}

resource "cloudflare_zero_trust_access_service_token" "watchdog_staging" {
  account_id = var.cloudflare_account_id
  name       = "infra3-watchdog-staging-probe"
  duration   = "8760h"
}

resource "cloudflare_zero_trust_access_application" "tcp_endpoints" {
  for_each = local.tcp_access_apps

  account_id = var.cloudflare_account_id
  name       = each.value.name
  type       = "self_hosted"
  domain     = each.value.hostname

  destinations = [
    {
      type = "public"
      uri  = each.value.hostname
    },
    {
      type = "public"
      uri  = each.value.alias_hostname
    },
  ]

  policies = [
    {
      name       = "${each.key}-ci-service-auth"
      decision   = "non_identity"
      precedence = 1
      include = concat(
        each.value.allow_ci_staging ? [
          {
            service_token = {
              token_id = cloudflare_zero_trust_access_service_token.ci_staging.id
            }
          },
        ] : [],
        each.value.allow_ci_production ? [
          {
            service_token = {
              token_id = cloudflare_zero_trust_access_service_token.ci_production.id
            }
          },
        ] : [],
      )
    },
  ]
}

resource "cloudflare_zero_trust_access_application" "browser_endpoints" {
  for_each = local.browser_access_apps

  account_id = var.cloudflare_account_id
  name       = each.value.name
  type       = "self_hosted"
  domain     = each.value.hostname

  destinations = [
    {
      type = "public"
      uri  = each.value.hostname
    },
  ]

  policies = [
    {
      name       = "${each.key}-human-allow"
      decision   = "allow"
      precedence = 1
      include = [
        {
          email = {
            email = var.owner_email
          }
        },
        {
          email = {
            email = var.ai_email
          }
        },
      ]
    },
    {
      name       = "${each.key}-probe-and-ci-auth"
      decision   = "non_identity"
      precedence = 2
      include = concat(
        [
          {
            service_token = {
              # A staging app admits the staging probe token only.
              token_id = (each.value.environment == "staging"
                ? cloudflare_zero_trust_access_service_token.watchdog_staging.id
              : cloudflare_zero_trust_access_service_token.watchdog.id)
            }
          },
          {
            service_token = {
              token_id = cloudflare_zero_trust_access_service_token.ci_production.id
            }
          },
        ],
        each.value.allow_ci_staging ? [
          {
            service_token = {
              token_id = cloudflare_zero_trust_access_service_token.ci_staging.id
            }
          },
        ] : [],
      )
    },
  ]

  lifecycle {
    precondition {
      condition     = trimspace(var.owner_email) != "" && trimspace(var.ai_email) != ""
      error_message = "owner_email and ai_email are required whenever human-gated L4/L5 public routes are enabled."
    }
  }
}

resource "cloudflare_zero_trust_tunnel_cloudflared_config" "gateway00" {
  account_id = var.cloudflare_account_id
  tunnel_id  = cloudflare_zero_trust_tunnel_cloudflared.gateway00.id

  # A route opens only after its Access gate exists.
  depends_on = [
    cloudflare_zero_trust_access_application.apps,
    cloudflare_zero_trust_access_application.browser_endpoints,
    cloudflare_zero_trust_access_application.tcp_endpoints,
  ]

  config = {
    ingress = concat(
      [
        for k in sort(keys(local.managed_routes)) : {
          hostname = local.managed_routes[k].hostname
          service  = local.managed_routes[k].service
          origin_request = startswith(local.managed_routes[k].service, "https://") ? {
            no_tls_verify = true
          } : null
        }
      ],
      [
        {
          service = "http_status:404"
        },
      ],
    )
  }

  lifecycle {
    precondition {
      condition = (
        length(setsubtract(local.active_public_route_keys, toset(keys(local.all_candidate_routes)))) == 0
      )
      error_message = "Every key in facts.yaml public_routes / enabled_public_route_keys must match a candidate route key in names.json."
    }
    precondition {
      condition     = alltrue([for k, m in local.route_zone_matches : length(m) == 1])
      error_message = "Every managed Tunnel route hostname must match exactly one configured Cloudflare zone ID (set cloudflare_zone_ids for extra zones such as truealpha.club)."
    }
  }
}

resource "cloudflare_dns_record" "tunnel_cnames" {
  for_each = local.managed_routes

  zone_id = try(local.route_zone_matches[each.key][0], "")
  name    = each.value.hostname
  type    = "CNAME"
  content = "${cloudflare_zero_trust_tunnel_cloudflared.gateway00.id}.cfargotunnel.com"
  proxied = true
  ttl     = 1

  # A route opens only after its Access gate exists.
  depends_on = [
    cloudflare_zero_trust_access_application.apps,
    cloudflare_zero_trust_access_application.browser_endpoints,
    cloudflare_zero_trust_access_application.tcp_endpoints,
  ]

  lifecycle {
    precondition {
      condition     = length(local.route_zone_matches[each.key]) == 1
      error_message = "Managed route '${each.key}' (${each.value.hostname}) must match exactly one configured Cloudflare zone ID."
    }
  }
}
