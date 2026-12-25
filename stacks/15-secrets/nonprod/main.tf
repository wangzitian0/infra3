locals {
  names = jsondecode(file("${path.module}/../../../names.json"))

  staging_instances = {
    for k, inst in local.names.instances : k => inst
    if inst.env == "staging" && length(inst.secret_paths) > 0
  }
}

# Staging policies and AppRoles moved to stacks/15-secrets/prod (#58) so
# infra3-ci-nonprod holds zero policy/role write capability. Detach from
# nonprod state without destroying live OpenBao roles or invalidating role IDs.
removed {
  from = vault_policy.staging_apps
  lifecycle {
    destroy = false
  }
}

removed {
  from = vault_approle_auth_backend_role.staging_apps
  lifecycle {
    destroy = false
  }
}
