# stacks/30-apps/production: the business apps pinned by production.json. Production reads nothing
# of staging (R-011), and an app on an external host needs nothing of the home network (R-016).
package main

import data.lib.dokploy
import data.lib.plan

deny contains msg if {
	plan.empty_plan
	msg := "[empty-plan] stacks/30-apps/production plan holds no resource and no change"
}

deny contains msg if some msg in dokploy.resource_errors

deny contains msg if some msg in dokploy.payload_errors

deny contains msg if {
	some res in dokploy.composes
	mentions(res, "/staging/")
	msg := sprintf("[production-staging-secret] %s: production references a staging secret path", [res.address])
}

deny contains msg if {
	some res in dokploy.composes
	on_external_host(res)
	mentions(res, internal_domain)
	msg := sprintf("[external-home-domain] %s: app on an external host uses the home domain", [res.address])
}

external_hosts contains host if {
	some host, machine in data.machines
	machine.external
}

on_external_host(res) if {
	some host in external_hosts
	contains(res.address, sprintf("%s_", [host]))
}

on_external_host(res) if {
	some host in external_hosts
	contains(sprintf("%v", [res.values.name]), sprintf("infra3-production-%s", [host]))
}

internal_domain := trim_space(data.internal_domain) if {
	trim_space(data.internal_domain) != ""
} else := sprintf("in.%s", [data.domain])

# The compose file, or any env key or value, holds the text.
mentions(res, text) if {
	contains(dokploy.compose_file(res), text)
}

mentions(res, text) if {
	is_object(res.values.env)
	some key, value in res.values.env
	some part in [key, value]
	is_string(part)
	contains(part, text)
}
