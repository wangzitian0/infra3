# Every AppRole binds one role to the one policy of the same name.
package main

import data.lib.plan

approles contains res if {
	some res in plan.resources
	res.type == "vault_approle_auth_backend_role"
}

approle_name(res) := lowered(object.get(res.values, "role_name", null))

usable(name) if {
	name != ""
	not contains(name, "${")
}

approle_role(res) := role_of(approle_name(res), lowered(res.name)) if usable(approle_name(res))

deny contains msg if {
	some res in approles
	not usable(approle_name(res))
	msg := sprintf("[approle-name] %s: the role name is not a known name", [res.address])
}

deny contains msg if {
	some res in approles
	usable(approle_name(res))
	not approle_role(res)
	msg := sprintf("[unauthorized-approle] %s: no role has this name", [res.address])
}

deny contains msg if {
	some res in approles
	approle_role(res).kind in batch_kinds
	lowered(object.get(res.values, "token_type", null)) != "batch"
	msg := sprintf("[batch-token] %s: the role needs batch tokens", [res.address])
}

bound_policies(res) if {
	is_array(res.values.token_policies)
	count(res.values.token_policies) > 0
}

deny contains msg if {
	some res in approles
	approle_role(res)
	not bound_policies(res)
	msg := sprintf("[token-policies] %s: the role binds no known policy", [res.address])
}

own_policy_only(res, names) if {
	is_array(names)
	every name in names {
		lowered(name) == approle_name(res)
	}
}

deny contains msg if {
	some res in approles
	approle_role(res)
	bound_policies(res)
	not one_own_policy(res)
	msg := sprintf("[approle-policy] %s: the role binds another policy than its own", [res.address])
}

one_own_policy(res) if {
	count(res.values.token_policies) == 1
	own_policy_only(res, res.values.token_policies)
}

deny contains msg if {
	some res in approles
	approle_role(res)
	names := object.get(res.values, "policies", null)
	names != null
	not own_policy_only(res, names)
	msg := sprintf("[legacy-policies] %s: the legacy policy list reaches further", [res.address])
}
