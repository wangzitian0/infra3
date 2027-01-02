locals {
  all_compose_stacks = merge(local.app_compose_stacks, var.compose_stacks)

  # Escape literal '$' as '$$' inside inlined sidecar configs and rewrite both
  # service configs[].source and top-level configs keys with a content-hash suffix
  # so Docker Compose v2 recreates affected containers whenever config bytes change.
  config_hashed_keys = {
    for k, s in local.all_compose_stacks : k => {
      for cfg_name, cfg_body in s.inline_configs :
      cfg_name => "${cfg_name}_${substr(sha256(cfg_body), 0, 8)}"
    }
  }

  rendered_compose = {
    for k, s in local.all_compose_stacks : k => (
      length(s.inline_configs) == 0 && length(s.image_overrides) == 0
      ? s.compose_file
      : yamlencode(merge(
        yamldecode(s.compose_file),
        {
          services = {
            for svc_name, svc in try(yamldecode(s.compose_file).services, {}) : svc_name => merge(
              svc,
              contains(keys(s.image_overrides), svc_name) ? {
                image = s.image_overrides[svc_name]
              } : {},
              contains(keys(svc), "configs") && length(s.inline_configs) > 0 ? {
                configs = [
                  for c in svc.configs : (
                    can(c.source) && contains(keys(local.config_hashed_keys[k]), c.source)
                    ? merge(c, { source = local.config_hashed_keys[k][c.source] })
                    : c
                  )
                ]
              } : {},
            )
          }
        },
        length(s.inline_configs) > 0 ? {
          configs = merge(
            try(yamldecode(s.compose_file).configs, {}),
            {
              for cfg_name, cfg_body in s.inline_configs :
              local.config_hashed_keys[k][cfg_name] => {
                content = replace(cfg_body, "$", "$$")
              }
            }
          )
        } : {},
      ))
    )
  }

  # The hash of what Dokploy is handed: the compose file and the plain settings, without the login to
  # the secret store, which changes on a rotation and has no place on a health page.
  settings_sha256 = {
    for k, s in local.all_compose_stacks : k => sha256(jsonencode([
      local.rendered_compose[k],
      s.sdk_env,
      { for name, value in s.extra_env : name => value if !contains(["VAULT_ROLE_ID", "VAULT_SECRET_ID"], name) },
    ]))
  }

  # Flatten infra2-sdk contract env keys (omitting unset optional keys) and merge extra_env.
  rendered_env = {
    for k, s in local.all_compose_stacks : k => merge(
      s.sdk_env == null ? {} : {
        for ek, ev in {
          DATABASE_URL                = s.sdk_env.DATABASE_URL
          REDIS_URL                   = s.sdk_env.REDIS_URL
          S3_ENDPOINT                 = s.sdk_env.S3_ENDPOINT
          S3_BUCKET                   = s.sdk_env.S3_BUCKET
          S3_REGION                   = s.sdk_env.S3_REGION
          S3_PUBLIC_ENDPOINT          = s.sdk_env.S3_PUBLIC_ENDPOINT
          OTEL_EXPORTER_OTLP_ENDPOINT = s.sdk_env.OTEL_EXPORTER_OTLP_ENDPOINT
          OTEL_SERVICE_NAME           = s.sdk_env.OTEL_SERVICE_NAME
          OPENPANEL_API_URL           = s.sdk_env.OPENPANEL_API_URL
          OPENPANEL_CLIENT_ID         = s.sdk_env.OPENPANEL_CLIENT_ID
          OPENPANEL_SCRIPT_URL        = s.sdk_env.OPENPANEL_SCRIPT_URL
          LLM_API_KEY                 = s.sdk_env.LLM_API_KEY
          LLM_BASE_URL                = s.sdk_env.LLM_BASE_URL
          PORT                        = s.sdk_env.PORT
          ENVIRONMENT                 = s.sdk_env.ENVIRONMENT
          SERVICE_VERSION             = s.sdk_env.SERVICE_VERSION
          IMAGE_DIGEST                = s.sdk_env.IMAGE_DIGEST
          CONFIGURATION_SHA256        = local.settings_sha256[k]
          RELEASE_ID                  = s.sdk_env.RELEASE_ID
          INFRA_SERVICE_ID            = s.sdk_env.INFRA_SERVICE_ID
          FORWARDED_ALLOW_IPS         = s.sdk_env.FORWARDED_ALLOW_IPS
          GITHUB_ACTIONS              = s.sdk_env.GITHUB_ACTIONS

          NEXT_PUBLIC_OTEL_EXPORTER_OTLP_ENDPOINT = s.sdk_env.NEXT_PUBLIC_OTEL_EXPORTER_OTLP_ENDPOINT
        } : ek => ev if ev != null
      },
      s.extra_env,
    )
  }

  domain_routes = {
    for entry in flatten([
      for sk, s in local.all_compose_stacks : [
        for dk, d in s.domains : {
          key          = "${sk}:${dk}"
          stack_key    = sk
          host         = d.host
          service_name = d.service_name
          port         = d.port
          path         = d.path
        }
      ]
    ]) : entry.key => entry
  }
}

resource "tls_private_key" "deploy" {
  count     = var.manage_deploy_ssh_key ? 1 : 0
  algorithm = "ED25519"
}

resource "dokploy_ssh_key" "deploy" {
  count       = var.manage_deploy_ssh_key ? 1 : 0
  name        = var.deploy_ssh_key_name
  description = "Managed by Infra3 modules/stack for remote Swarm deployments"
  private_key = tls_private_key.deploy[0].private_key_openssh
  public_key  = trimspace(tls_private_key.deploy[0].public_key_openssh)
}

resource "dokploy_server" "remote" {
  for_each = var.remote_servers

  name        = each.key
  ip_address  = each.value.ip_address
  port        = each.value.port
  username    = each.value.username
  server_type = each.value.server_type
  ssh_key_id  = var.manage_deploy_ssh_key ? dokploy_ssh_key.deploy[0].id : null
}

resource "dokploy_project" "stack" {
  for_each = local.all_compose_stacks

  name          = each.value.project_name
  description   = each.value.project_description
  force_destroy = var.force_destroy_projects
}

resource "dokploy_compose" "stack" {
  for_each = local.all_compose_stacks

  name             = "${each.value.app}-${each.value.env}"
  app_name_prefix  = "${each.value.app}-${each.value.env}"
  description      = "${each.value.app} (${each.value.env}) version ${each.value.version}"
  environment_id   = dokploy_project.stack[each.key].default_environment_id
  compose_type     = "docker-compose"
  server_id        = each.value.server_id
  deploy_on_change = false
  pull_images      = true
  command          = each.value.command
  env              = local.rendered_env[each.key]

  raw {
    compose_file = local.rendered_compose[each.key]
  }
}

# TLS terminates at Cloudflare Tunnel; compose Traefik labels set tls=true without a resolver.
resource "dokploy_domain" "route" {
  for_each = local.domain_routes

  compose_id       = dokploy_compose.stack[each.value.stack_key].id
  service_name     = each.value.service_name
  host             = each.value.host
  path             = each.value.path
  port             = each.value.port
  https            = false
  certificate_type = "none"
}

resource "dokploy_deployment" "redeploy" {
  for_each   = { for k, s in local.all_compose_stacks : k => s if s.deploy_on_change }
  depends_on = [dokploy_domain.route]

  compose_id = dokploy_compose.stack[each.key].id
  timeout    = "10m"
  triggers = {
    version = each.value.version
    compose = sha1(local.rendered_compose[each.key])
    env     = sha1(jsonencode(local.rendered_env[each.key]))
    domains = sha1(jsonencode({
      for dk, d in local.domain_routes : dk => {
        host         = d.host
        service_name = d.service_name
        port         = d.port
        path         = d.path
      } if d.stack_key == each.key
    }))
  }
}
