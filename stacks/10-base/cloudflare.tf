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
              token_id = var.ci_staging_service_token_id
            }
          },
        ] : [],
        each.value.allow_ci_production ? [
          {
            service_token = {
              token_id = var.ci_production_service_token_id
            }
          },
        ] : [],
      )
    },
  ]
}

resource "cloudflare_zero_trust_tunnel_cloudflared_config" "gateway00" {
  account_id = var.cloudflare_account_id
  tunnel_id  = var.gateway00_tunnel_id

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
}

resource "cloudflare_dns_record" "tunnel_cnames" {
  for_each = local.zone_cnames

  zone_id = var.cloudflare_zone_id
  name    = each.value.hostname
  type    = "CNAME"
  content = "${var.gateway00_tunnel_id}.cfargotunnel.com"
  proxied = true
  ttl     = 1
}
