# stacks/10-base: the Cloudflare edge and what it may hold (R-005, R-016, R-021).
package main

import data.lib.plan

deny contains msg if {
	plan.empty_plan
	msg := "[empty-plan] stacks/10-base plan holds no resource and no change"
}

edge_types := {
	"cloudflare_d1_database",
	"cloudflare_dns_record",
	"cloudflare_workers_cron_trigger",
	"cloudflare_workers_kv_namespace",
	"cloudflare_workers_script",
	"cloudflare_workers_script_subdomain",
	"cloudflare_zero_trust_access_application",
	"cloudflare_zero_trust_access_policy",
	"cloudflare_zero_trust_access_service_token",
	"cloudflare_zero_trust_tunnel_cloudflared_config",
}

deny contains msg if {
	some res in plan.resources
	not res.type in edge_types
	msg := sprintf("[resource-type] %s: not a cloud edge resource: %s", [res.address, res.type])
}

# The index of every entry at an address, from the changes and the planned values.
indexes(address) := {entry.index |
	some entry in array.concat(plan.changes, [res | some res in plan.planned])
	plan.address(entry) == address
	entry.index != null
}

# Hosts and permissions of the rescue path and the machines outside the pool: never in IaC.
rescue_reference := `\b(ont|ops00|pve|pve_host|router|Sys\.Modify|Perm\.Modify)\b`

described(res) := {sprintf("%v", [value]) |
	some value in [
		res.address,
		res.name,
		object.get(res.values, "name", ""),
		object.get(res.values, "domain", ""),
	]
} | {sprintf("%v", [index]) | some index in indexes(res.address)}

deny contains msg if {
	some res in plan.resources
	some text in described(res)
	regex.match(rescue_reference, text)
	msg := sprintf("[rescue-reference] %s: names a rescue or host resource", [res.address])
}

# Destroying or replacing one of these loses state (R-021).
stateful_types := {
	"cloudflare_d1_database",
	"cloudflare_workers_kv_namespace",
	"vault_auth_backend",
	"vault_mount",
}

deny contains msg if {
	some rc in plan.changes
	rc.type in stateful_types
	some action in rc.change.actions
	action in {"delete", "forget"}
	msg := sprintf("[delete-lock] %s: destroys or forgets a stateful resource", [plan.address(rc)])
}
