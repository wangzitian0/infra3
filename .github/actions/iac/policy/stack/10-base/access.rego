# Who the Access gates of stacks/10-base let through (R-008).
package main

import data.lib.plan

gates contains res if {
	some res in plan.resources
	contains(res.type, "access")
	not endswith(res.type, "_service_token")
}

# A standalone policy resource is one policy; an application holds a list of them.
standalone(res) := endswith(res.type, "_policy")

raw_policies(res) := res.values if standalone(res)

raw_policies(res) := object.get(res.values, "policies", null) if not standalone(res)

# A list of objects, one object or nothing at all. Anything else is undefined, so it is refused.
listed(value) := value if {
	is_array(value)
	every item in value {
		is_object(item)
	}
}

listed(value) := [value] if is_object(value)

listed(value) := [] if value == null

access_policies contains [res, policy] if {
	some res in gates
	some policy in listed(raw_policies(res))
}

has_policies(res) if count(listed(raw_policies(res))) > 0

deny contains msg if {
	some res in gates
	not has_policies(res)
	msg := sprintf("[access-policies] %s: missing or invalid Access policies", [res.address])
}

decision(policy) := lower(sprintf("%v", [object.get(policy, "decision", "")]))

include(policy) := listed(object.get(policy, "include", null))

deny contains msg if {
	some [res, policy] in access_policies
	not include(policy)
	msg := sprintf("[access-include] %s: invalid include list", [res.address])
}

# Selectors that admit anybody.
dangerous(items) if {
	some item in items
	not object.get(item, "everyone", null) in {null, false}
}

dangerous(items) if {
	some item in items
	not object.get(item, "any_valid_service_token", null) in {null, false}
}

dangerous(items) if {
	walk(items, [_, value])
	value in {"0.0.0.0/0", "::/0"}
}

# `bypass` is allowed only where every destination is the Proxmox console websocket.
console_path := `^/api2/json/nodes/[^/]+/(qemu|lxc)/[0-9]+/vncwebsocket$`

other_target := "<non_uri_destination>"

as_target(value) := value if is_string(value)

as_target(value) := other_target if not is_string(value)

destination(item) := item.uri if plain_uri(item)

destination(item) := other_target if not plain_uri(item)

plain_uri(item) if {
	is_string(item.uri)
	trim_space(item.uri) != ""
	count(object.keys(item) - {"type", "uri"}) == 0
}

scalar_targets(values) := {as_target(value) |
	some key in ["domain", "path"]
	value := values[key]
	value != null
}

domain_targets(value) := set() if value == null

domain_targets(value) := {as_target(item) | some item in value} if is_array(value)

domain_targets(value) := {other_target} if {
	value != null
	not is_array(value)
}

destination_targets(value) := set() if value == null

destination_targets(value) := {destination(item) | some item in value} if is_array(value)

destination_targets(value) := {other_target} if {
	value != null
	not is_array(value)
}

access_targets(values) := union({
	scalar_targets(values),
	domain_targets(object.get(values, "self_hosted_domains", null)),
	destination_targets(object.get(values, "destinations", null)),
})

console_only(res) if {
	not standalone(res)
	found := access_targets(res.values)
	count(found) > 0
	every target in found {
		endswith(target, console_path)
	}
}

deny contains msg if {
	some [res, policy] in access_policies
	include(policy)
	decision(policy) == "bypass"
	not console_only(res)
	msg := sprintf("[access-bypass] %s: bypass outside the console websocket", [res.address])
}

service_token_only(items) if {
	count(items) > 0
	not dangerous(items)
	every item in items {
		not object.get(item, "service_token", null) in {null, false, 0}
	}
}

deny contains msg if {
	some [res, policy] in access_policies
	decision(policy) in {"non_identity", "service_auth"}
	items := include(policy)
	not service_token_only(items)
	msg := sprintf("[access-service-token] %s: non-identity policy without a service token", [res.address])
}

named_only(items) if {
	count(items) > 0
	not dangerous(items)
	every item in items {
		count(item) > 0
	}
}

deny contains msg if {
	some [res, policy] in access_policies
	decision(policy) == "allow"
	items := include(policy)
	not named_only(items)
	msg := sprintf("[access-allow] %s: allow policy admits anybody or nobody named", [res.address])
}

deny contains msg if {
	some [res, policy] in access_policies
	include(policy)
	not decision(policy) in {"allow", "bypass", "non_identity", "service_auth"}
	msg := sprintf("[access-decision] %s: unknown Access decision", [res.address])
}
