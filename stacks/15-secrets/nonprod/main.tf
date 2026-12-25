locals {
  names = jsondecode(file("${path.module}/../../../names.json"))

  staging_instances = {
    for k, inst in local.names.instances : k => inst
    if inst.env == "staging" && length(inst.secret_paths) > 0
  }
}

resource "vault_policy" "staging_apps" {
  for_each = local.staging_instances

  name = "infra3-staging-${each.value.app}"
  policy = join("\n\n", concat(
    [
      for _, sp in each.value.secret_paths : <<-EOT
        path "kv/data/${sp}" {
          capabilities = ["read"]
        }
      EOT
    ],
    [
      <<-EOT
        path "kv/data/+/production/*" {
          capabilities = ["deny"]
        }
      EOT
    ],
  ))
}

resource "vault_approle_auth_backend_role" "staging_apps" {
  for_each = local.staging_instances

  backend        = "approle"
  role_name      = "infra3-staging-${each.value.app}"
  token_policies = [vault_policy.staging_apps[each.key].name]
  token_ttl      = 3600
  token_max_ttl  = 14400
}
