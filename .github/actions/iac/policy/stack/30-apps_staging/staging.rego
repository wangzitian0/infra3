# stacks/30-apps/staging: the business apps on ubuntu100. Staging reaches nothing of production (R-011).
package main

import data.lib.dokploy
import data.lib.plan

deny contains msg if {
	plan.empty_plan
	msg := "[empty-plan] stacks/30-apps/staging plan holds no resource and no change"
}

deny contains msg if some msg in dokploy.resource_errors

deny contains msg if some msg in dokploy.payload_errors

production_paths := {"/srv/infra3-prod", "/srv/rustfs/data"}

deny contains msg if {
	some res in dokploy.composes
	some path in production_paths
	mentions(res, path)
	msg := sprintf("[staging-prod-path] %s: staging mounts production path %s", [res.address, path])
}

deny contains msg if {
	some res in dokploy.composes
	mentions(res, "/production/")
	msg := sprintf("[staging-prod-secret] %s: staging references a production secret path", [res.address])
}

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
