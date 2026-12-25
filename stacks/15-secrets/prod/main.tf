locals {
  names = jsondecode(file("${path.module}/../../../names.json"))

  prod_instances = {
    for k, inst in local.names.instances : k => inst
    if inst.env == "production" && length(inst.secret_paths) > 0
  }
}

resource "vault_mount" "kv" {
  path        = "kv"
  type        = "kv"
  description = "Infra3 KV v2 secrets store (no 1Password Connect Server, R-014)"
  options = {
    version = "2"
  }
}

resource "vault_auth_backend" "approle" {
  type = "approle"
  path = "approle"
}

resource "vault_policy" "prod_apps" {
  for_each = local.prod_instances

  name = "infra3-production-${each.value.app}"
  policy = join("\n\n", concat(
    [
      for _, sp in each.value.secret_paths : <<-EOT
        path "${vault_mount.kv.path}/data/${sp}" {
          capabilities = ["read"]
        }
      EOT
    ],
    [
      <<-EOT
        path "${vault_mount.kv.path}/data/+/staging/*" {
          capabilities = ["deny"]
        }
      EOT
    ],
  ))
}

resource "vault_approle_auth_backend_role" "prod_apps" {
  for_each = local.prod_instances

  backend        = vault_auth_backend.approle.path
  role_name      = "infra3-production-${each.value.app}"
  token_policies = [vault_policy.prod_apps[each.key].name]
  token_ttl      = 3600
  token_max_ttl  = 14400
}

# Scoped AppRole for GitHub staging CI driving stacks/15-secrets/nonprod without root token.
# OpenBao/Vault ACLs only allow '*' as a trailing suffix, so env prefixes the role/policy name.
resource "vault_policy" "ci_nonprod" {
  name   = "infra3-ci-nonprod"
  policy = <<-EOT
    path "${vault_mount.kv.path}/data/+/staging/*" {
      capabilities = ["create", "read", "update", "delete", "list"]
    }
    path "${vault_mount.kv.path}/metadata/+/staging/*" {
      capabilities = ["create", "read", "update", "delete", "list"]
    }
    path "sys/policies/acl/infra3-staging-*" {
      capabilities = ["create", "read", "update", "delete", "list"]
    }
    path "auth/${vault_auth_backend.approle.path}/role/infra3-staging-*" {
      capabilities = ["create", "read", "update", "delete", "list"]
    }
    path "sys/mounts" {
      capabilities = ["read"]
    }
    path "sys/mounts/*" {
      capabilities = ["read"]
    }
    path "sys/auth" {
      capabilities = ["read"]
    }
    path "${vault_mount.kv.path}/data/+/production/*" {
      capabilities = ["deny"]
    }
    path "${vault_mount.kv.path}/metadata/+/production/*" {
      capabilities = ["deny"]
    }
    path "sys/policies/acl/infra3-production-*" {
      capabilities = ["deny"]
    }
    path "auth/${vault_auth_backend.approle.path}/role/infra3-production-*" {
      capabilities = ["deny"]
    }
  EOT
}

resource "vault_approle_auth_backend_role" "ci_nonprod" {
  backend        = vault_auth_backend.approle.path
  role_name      = "infra3-ci-nonprod"
  token_policies = [vault_policy.ci_nonprod.name]
  token_ttl      = 1800
  token_max_ttl  = 3600
}
