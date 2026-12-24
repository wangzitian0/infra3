# Business Cloudflare Tunnel terminated on gateway00 (ingress routes live in stacks/10-base).
resource "cloudflare_zero_trust_tunnel_cloudflared" "gateway00" {
  account_id = var.cloudflare_account_id
  name       = "infra3-gateway00"
  config_src = "cloudflare"
}

data "cloudflare_zero_trust_tunnel_cloudflared_token" "gateway00" {
  account_id = var.cloudflare_account_id
  tunnel_id  = cloudflare_zero_trust_tunnel_cloudflared.gateway00.id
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

# Non-rescue Access applications only; L1 rescue Access apps and DNS records stay outside this stack.
resource "cloudflare_zero_trust_access_application" "apps" {
  for_each = local.access_apps

  account_id = var.cloudflare_account_id
  name       = each.value.name
  type       = "self_hosted"
  domain     = each.value.hostname

  destinations = [
    {
      type = "public"
      uri  = each.value.hostname
      overrides = length(each.value.public_path_patterns) > 0 ? [
        for pattern in each.value.public_path_patterns : {
          behavior     = "public"
          path_pattern = pattern
        }
      ] : null
    },
  ]

  policies = [
    {
      name       = "${each.key}-allow"
      decision   = "allow"
      precedence = 1
      include = concat(
        [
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
        ],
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
