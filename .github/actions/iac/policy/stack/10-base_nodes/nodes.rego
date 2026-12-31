# stacks/10-base/nodes: the persistent worker hosts registered on the home Dokploy (R-016).
package main

import data.lib.dokploy
import data.lib.plan

deny contains msg if {
	plan.empty_plan
	msg := "[empty-plan] stacks/10-base/nodes plan holds no resource and no change"
}

deny contains msg if some msg in dokploy.resource_errors

# An external VPS must not depend on the home control plane.
deny contains msg if {
	some res in plan.resources
	res.type == "dokploy_server"
	some name, machine in data.machines
	machine.external
	contains(sprintf("%v", [object.get(res.values, "ip_address", "")]), name)
	msg := sprintf("[external-server] %s: external host registered on the home Dokploy", [res.address])
}
