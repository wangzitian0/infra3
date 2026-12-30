locals {
  names = jsondecode(file("${path.module}/../../../names.json"))

  prod_instances = {
    for k, inst in local.names.instances : k => inst
    if inst.env == "production" && length(inst.secret_paths) > 0
  }

  staging_instances = {
    for k, inst in local.names.instances : k => inst
    if inst.env == "staging" && length(inst.secret_paths) > 0
  }
}

resource "vault_mount" "kv" {
  path        = "kv"
  type        = "kv"
  description = "Infra3 KV v2 secrets store (no 1Password Connect Server, R-014)"
  options = {
    version = "2"
  }

  lifecycle {
    prevent_destroy = true
  }
}

resource "vault_auth_backend" "approle" {
  type = "approle"
  path = "approle"

  lifecycle {
    prevent_destroy = true
  }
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

# Staging policies and AppRoles live in prod state (#58) so infra3-ci-nonprod
# holds zero policy or role write capabilities.
resource "vault_policy" "staging_apps" {
  for_each = local.staging_instances

  name = "infra3-staging-${each.value.app}"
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
        path "${vault_mount.kv.path}/data/+/production/*" {
          capabilities = ["deny"]
        }
      EOT
    ],
  ))
}

resource "vault_approle_auth_backend_role" "staging_apps" {
  for_each = local.staging_instances

  backend        = vault_auth_backend.approle.path
  role_name      = "infra3-staging-${each.value.app}"
  token_policies = [vault_policy.staging_apps[each.key].name]
  token_ttl      = 3600
  token_max_ttl  = 14400
}

# Scoped AppRole for GitHub staging CI (KV staging/* data/metadata only;
# policies and AppRoles are owned exclusively by stacks/15-secrets/prod, #58).
resource "vault_policy" "ci_nonprod" {
  name   = "infra3-ci-nonprod"
  policy = <<-EOT
    path "${vault_mount.kv.path}/data/+/staging/*" {
      capabilities = ["create", "read", "update", "delete", "list"]
    }
    path "${vault_mount.kv.path}/metadata/+/staging/*" {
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
    path "sys/policies/*" {
      capabilities = ["deny"]
    }
    path "auth/${vault_auth_backend.approle.path}/role/*" {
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

# Least-privilege batch AppRole for Raft snapshots (#299).
resource "vault_policy" "openbao_snapshot" {
  name   = "infra3-openbao-snapshot"
  policy = <<-EOT
    path "sys/storage/raft/snapshot" {
      capabilities = ["read"]
    }
    path "${vault_mount.kv.path}/data/*" {
      capabilities = ["deny"]
    }
  EOT
}

resource "vault_approle_auth_backend_role" "openbao_snapshot" {
  backend        = vault_auth_backend.approle.path
  role_name      = "infra3-openbao-snapshot"
  token_policies = [vault_policy.openbao_snapshot.name]
  token_type     = "batch"
  token_ttl      = 900
  token_max_ttl  = 3600
}

# Least-privilege batch AppRole for snapshot change detection (#299).
resource "vault_policy" "snapshot_trigger" {
  name   = "infra3-snapshot-trigger"
  policy = <<-EOT
    path "${vault_mount.kv.path}/metadata/*" {
      capabilities = ["read", "list"]
    }
    path "sys/policies/acl" {
      capabilities = ["list"]
    }
    path "sys/policies/acl/*" {
      capabilities = ["read", "list"]
    }
    path "${vault_mount.kv.path}/data/*" {
      capabilities = ["deny"]
    }
  EOT
}

resource "vault_approle_auth_backend_role" "snapshot_trigger" {
  backend        = vault_auth_backend.approle.path
  role_name      = "infra3-snapshot-trigger"
  token_policies = [vault_policy.snapshot_trigger.name]
  token_type     = "batch"
  token_ttl      = 900
  token_max_ttl  = 3600
}

# Scoped read-only batch AppRoles for release acceptance telemetry checks (#243).
resource "vault_policy" "ci_monitoring" {
  for_each = toset(["staging", "production"])

  name   = "infra3-ci-${each.key}-monitoring"
  policy = <<-EOT
    path "${vault_mount.kv.path}/data/ci/${each.key}/monitoring" {
      capabilities = ["read"]
    }
  EOT
}

resource "vault_approle_auth_backend_role" "ci_monitoring" {
  for_each = toset(["staging", "production"])

  backend        = vault_auth_backend.approle.path
  role_name      = "infra3-ci-${each.key}-monitoring"
  token_policies = [vault_policy.ci_monitoring[each.key].name]
  token_type     = "batch"
  token_ttl      = 1800
  token_max_ttl  = 3600
}

# Scoped read-only batch AppRole for dokploy00 snapshot env rendering (#296, #299).
# Keeps vault_policy.openbao_snapshot strictly denied on kv/data/*.
resource "vault_policy" "prod_backups" {
  for_each = toset(["dokploy00"])

  name   = "infra3-backup-production-${each.key}"
  policy = <<-EOT
    path "${vault_mount.kv.path}/data/backup/production/${each.key}" {
      capabilities = ["read"]
    }
  EOT
}

resource "vault_approle_auth_backend_role" "prod_backups" {
  for_each = toset(["dokploy00"])

  backend        = vault_auth_backend.approle.path
  role_name      = "infra3-backup-production-${each.key}"
  token_policies = [vault_policy.prod_backups[each.key].name]
  token_type     = "batch"
  token_ttl      = 900
  token_max_ttl  = 3600
}
