# Reads a `tofu show -json` plan. Shared by every stack; holds no deny rule of its own.
# Messages name addresses, types and key names only, never a value.
package lib.plan

# Planned resources of the root module and every child module, at any depth.
planned contains res if {
	[path, res] := walk(input.planned_values.root_module)
	count(path) >= 2
	count(path) % 2 == 0
	path[count(path) - 2] == "resources"
	not _other_branch(path)
}

_other_branch(path) if {
	some i, key in path
	i % 2 == 0
	i < count(path) - 2
	key != "child_modules"
}

address(res) := res.address if res.address

address(res) := sprintf("%v.%v", [object.get(res, "type", ""), object.get(res, "name", "")]) if not res.address

changes := [rc |
	some rc in input.resource_changes
	is_object(rc)
]

_actions(rc) := {action | some action in rc.change.actions}

_written(rc) if _actions(rc) & {"create", "update"} != set()

_written_addresses contains address(rc) if {
	some rc in changes
	_written(rc)
}

_removed_addresses contains address(rc) if {
	some rc in changes
	_actions(rc) in [{"delete"}, {"forget"}]
	not address(rc) in _written_addresses
}

_planned_addresses contains address(res) if some res in planned

_after(rc) := rc.change.after if is_object(rc.change.after)

_after(rc) := {} if not is_object(object.get(rc, ["change", "after"], null))

_unknown(rc) := {key |
	some key, flag in rc.change.after_unknown
	flag == true
}

_resource(res, values, unknown) := {
	"address": address(res),
	"type": object.get(res, "type", ""),
	"name": object.get(res, "name", ""),
	"values": values,
	"unknown": unknown,
}

# What stands after the plan: the planned values, overlaid by each create or update (a value
# known only after apply is dropped and listed in `unknown`), without what is deleted or forgotten.
resources contains _resource(rc, object.remove(_after(rc), _unknown(rc)), _unknown(rc)) if {
	some rc in changes
	_written(rc)
}

resources contains _resource(res, object.get(res, "values", {}), set()) if {
	some res in planned
	not address(res) in _written_addresses
	not address(res) in _removed_addresses
}

resources contains _resource(rc, rc.change.after, set()) if {
	some rc in changes
	not _written(rc)
	is_object(rc.change.after)
	not address(rc) in _planned_addresses
	not address(rc) in _written_addresses
	not address(rc) in _removed_addresses
}

# A plan with nothing in it was not checked, so it must not pass.
empty_plan if {
	count(resources) == 0
	count(changes) == 0
}
