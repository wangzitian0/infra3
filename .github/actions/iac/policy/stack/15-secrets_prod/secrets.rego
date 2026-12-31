# stacks/15-secrets/prod: the OpenBao mount, AppRole backend, policies, roles and KV entries.
# R-021: no stateful secret resource is destroyed. R-011: no policy or role reaches past its role.
package main

import data.lib.plan

deny contains msg if {
	plan.empty_plan
	msg := "[empty-plan] stacks/15-secrets/prod plan holds no resource and no change"
}

# Resource types that the repository classifies; a new one must be classified before it is applied.
stateful_types := {
	"cloudflare_d1_database",
	"cloudflare_workers_kv_namespace",
	"vault_auth_backend",
	"vault_mount",
}

stateless_types := {
	"cloudflare_dns_record",
	"cloudflare_workers_cron_trigger",
	"cloudflare_workers_script",
	"cloudflare_workers_script_subdomain",
	"cloudflare_zero_trust_access_application",
	"cloudflare_zero_trust_access_service_token",
	"cloudflare_zero_trust_tunnel_cloudflared",
	"cloudflare_zero_trust_tunnel_cloudflared_config",
	"proxmox_virtual_environment_firewall_ipset",
	"proxmox_virtual_environment_firewall_options",
	"proxmox_virtual_environment_firewall_rules",
	"vault_approle_auth_backend_role",
	"vault_policy",
}

kv_type := "vault_kv_secret_v2"

classified_types := (stateful_types | stateless_types) | {kv_type}

deny contains msg if {
	some res in plan.resources
	not res.type in classified_types
	msg := sprintf("[resource-type] %s: unclassified resource type", [res.address])
}

# A deleted or forgotten resource is not among the resources, so the changes are read too.
deny contains msg if {
	some rc in plan.changes
	rc.type != ""
	not rc.type in classified_types
	msg := sprintf("[resource-type] %s: unclassified resource type", [plan.address(rc)])
}

deny contains msg if {
	some rc in plan.changes
	rc.type in stateful_types | {kv_type}
	some action in rc.change.actions
	action in {"delete", "forget"}
	msg := sprintf("[destroy-state] %s: a stateful secret resource is destroyed", [plan.address(rc)])
}

# A KV entry holds no value in the plan or the state: values are write-only.
blank_values := {"data": {null, {}, []}, "data_json": {null, ""}}

deny contains msg if {
	some res in plan.resources
	res.type == kv_type
	some key, blank in blank_values
	not object.get(res.values, key, null) in blank
	msg := sprintf("[kv-plaintext] %s: %s would be kept in state", [res.address, key])
}

deny contains msg if {
	some rc in plan.changes
	rc.type == kv_type
	some key, blank in blank_values
	not object.get(rc, ["change", "after", key], null) in blank
	msg := sprintf("[kv-plaintext] %s: %s would be kept in state", [plan.address(rc), key])
}

deny contains msg if {
	some rc in plan.changes
	rc.type == kv_type
	some key, _ in blank_values
	not object.get(rc, ["change", "after_unknown", key], false) in {false, null, "", 0, {}, []}
	msg := sprintf("[kv-plaintext] %s: %s is computed into state", [plan.address(rc), key])
}

kv_entries contains res if {
	some res in plan.resources
	res.type == kv_type
}

deny contains msg if {
	some res in kv_entries
	not mount_is_kv(res.values)
	msg := sprintf("[kv-mount] %s: the mount is not kv", [res.address])
}

mount_is_kv(values) if {
	trim_space(values.mount) == "kv"
}

deny contains msg if {
	some res in kv_entries
	not kv_name_allowed(res.values)
	msg := sprintf("[kv-name] %s: the secret name is not one the inventory allows", [res.address])
}

kv_name_allowed(values) if {
	parts := split(trim_space(values.name), "/")
	count(parts) == 3
	parts[0] == "backup"
	parts[1] == "production"
	parts[2] in backup_hosts
}

kv_name_allowed(values) if {
	parts := split(trim_space(values.name), "/")
	count(parts) == 3
	parts[0] == "ci"
	parts[1] in monitoring_envs
	parts[2] == "monitoring"
}

kv_name_allowed(values) if {
	name := trim_space(values.name)
	parts := split(name, "/")
	count(parts) >= 3
	parts[1] in {"production", "staging"}
	lower(parts[0]) in apps_in(parts[1])
	leaf := concat("/", array.slice(parts, 2, count(parts)))
	regex.match(`^[A-Za-z0-9_.-]+(/[A-Za-z0-9_.-]+)*$`, leaf)
	not "." in array.slice(parts, 2, count(parts))
	not contains(name, "..")
}

backup_hosts := {"data00", "dokploy00", "prod00"}

monitoring_envs := {"production", "staging"}

# The apps that facts.yaml deploys to an environment.
apps_in(env) := {lower(app) |
	some app, spec in data.apps
	env in spec.envs
}
