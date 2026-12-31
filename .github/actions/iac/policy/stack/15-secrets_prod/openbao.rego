# Least privilege of OpenBao policies and AppRoles. Every role has a closed list of grants, so a
# grant that reaches another environment, the policies, the AppRoles or the KV data is one that
# is not on the list.
package main

import data.lib.plan

default lowered(_) := ""

lowered(value) := lower(trim_space(value)) if is_string(value)

# The role that a policy or AppRole name stands for. The resource name must fit it.
role_of(name, label) := {"kind": "ci_nonprod"} if {
	name == "infra3-ci-nonprod"
	label in {"", "ci_nonprod"}
}

role_of(name, label) := {"kind": "raft_snapshot"} if {
	name == "infra3-openbao-snapshot"
	label in {"", "openbao_snapshot", "raft_snapshot"}
}

role_of(name, label) := {"kind": "snapshot_trigger"} if {
	name == "infra3-snapshot-trigger"
	label in {"", "snapshot_trigger"}
}

role_of(name, label) := {"kind": "prod_app", "target": app} if {
	startswith(name, "infra3-production-")
	label in {"", "prod_apps"}
	app := trim_prefix(name, "infra3-production-")
	app in apps_in("production")
}

role_of(name, label) := {"kind": "staging_app", "target": app} if {
	startswith(name, "infra3-staging-")
	label in {"", "staging_apps"}
	app := trim_prefix(name, "infra3-staging-")
	app in apps_in("staging")
}

role_of(name, label) := {"kind": "prod_backup", "target": host} if {
	startswith(name, "infra3-backup-production-")
	host := trim_prefix(name, "infra3-backup-production-")
	host in backup_hosts
	label in {"", "backup_hosts", "prod_backups", sprintf("backup_%s", [host])}
}

role_of(name, label) := {"kind": "ci_monitoring", "target": env} if {
	startswith(name, "infra3-ci-")
	endswith(name, "-monitoring")
	env := trim_suffix(trim_prefix(name, "infra3-ci-"), "-monitoring")
	env in monitoring_envs
	label in {"", "ci_monitoring", sprintf("ci_%s_monitoring", [env])}
}

batch_kinds := {"ci_monitoring", "prod_backup", "raft_snapshot", "snapshot_trigger"}

policies contains res if {
	some res in plan.resources
	res.type == "vault_policy"
}

policy_role(res) := role_of(lowered(object.get(res.values, "name", null)), lowered(res.name))

deny contains msg if {
	some res in policies
	not policy_role(res)
	msg := sprintf("[unauthorized-policy] %s: no role has this policy", [res.address])
}

# The policy text of a plan is rendered: no template is left to expand, and no escape is used.
has_text(text) if {
	is_string(text)
	trim_space(text) != ""
}

templated(text) if regex.match(`\$\{|%\{|^\s*<<`, text)

deny contains msg if {
	some res in policies
	not has_text(object.get(res.values, "policy", null))
	msg := sprintf("[policy-text] %s: the policy is not a known, non-empty string", [res.address])
}

deny contains msg if {
	some res in policies
	templated(res.values.policy)
	msg := sprintf("[policy-template] %s: the policy holds an unexpanded template", [res.address])
}

deny contains msg if {
	some res in policies
	contains(res.values.policy, "\\")
	msg := sprintf("[policy-escape] %s: the policy holds a backslash", [res.address])
}

literal(text) if {
	has_text(text)
	not templated(text)
	not contains(text, "\\")
}

parses(text) if _ = parse_config("hcl2", text)

deny contains msg if {
	some res in policies
	literal(res.values.policy)
	not parses(res.values.policy)
	msg := sprintf("[policy-syntax] %s: the policy is not valid HCL", [res.address])
}

documents contains {"res": res, "doc": doc} if {
	some res in policies
	literal(res.values.policy)
	doc := parse_config("hcl2", res.values.policy)
}

deny contains msg if {
	some entry in documents
	some key, _ in entry.doc
	key != "path"
	msg := sprintf("[policy-directive] %s: the policy holds more than path blocks", [entry.res.address])
}

deny contains msg if {
	some entry in documents
	not has_paths(entry.doc)
	msg := sprintf("[policy-no-path] %s: the policy has no path block", [entry.res.address])
}

has_paths(doc) if {
	is_object(doc.path)
	count(doc.path) > 0
}

# One entry for every path block: the policy, the path and the block.
blocks contains {"res": entry.res, "path": path, "body": body} if {
	some entry in documents
	is_object(entry.doc.path)
	some path, value in entry.doc.path
	some body in array.concat([], value)
}

# A path with two labels is not a list of blocks.
deny contains msg if {
	some entry in documents
	is_object(entry.doc.path)
	some value in entry.doc.path
	not is_array(value)
	msg := sprintf("[path-directive] %s: a path block holds more than capabilities", [entry.res.address])
}

deny contains msg if {
	some block in blocks
	not only_capabilities(block.body)
	msg := sprintf("[path-directive] %s: a path block holds more than capabilities", [block.res.address])
}

only_capabilities(body) if count(object.keys(body) - {"capabilities"}) == 0

deny contains msg if {
	some block in blocks
	control_character(block.path)
	msg := sprintf("[path-control] %s: a path holds a control character", [block.res.address])
}

control_character(path) if regex.match(`[\x00-\x1f]`, path)

valid_capabilities := {"create", "delete", "deny", "list", "patch", "read", "sudo", "update"}

capabilities_valid(body) if {
	is_array(body.capabilities)
	count(body.capabilities) > 0
	every capability in body.capabilities {
		lowered(capability) in valid_capabilities
	}
}

deny contains msg if {
	some block in blocks
	only_capabilities(block.body)
	not capabilities_valid(block.body)
	msg := sprintf("[capabilities] %s: a path block has no valid capability list", [block.res.address])
}

# What a policy allows or denies on a path, over all of its well-formed blocks.
capabilities_of(res, path) := {lowered(capability) |
	some block in blocks
	block.res == res
	block.path == path
	only_capabilities(block.body)
	capabilities_valid(block.body)
	some capability in block.body.capabilities
}

# A grant is a path with more than `deny`: the role, the path and what it allows.
grants contains {"res": block.res, "role": role, "path": block.path, "allowed": allowed} if {
	some block in blocks
	role := policy_role(block.res)
	not control_character(block.path)
	allowed := capabilities_of(block.res, block.path) - {"deny"}
	count(allowed) > 0
}

# A CI role must deny each of these, and grant nothing on them.
required_denies := {
	"auth/approle/role/*",
	"kv/data/+/production/*",
	"kv/metadata/+/production/*",
	"sys/policies/*",
}

deny contains msg if {
	some entry in documents
	policy_role(entry.res).kind == "ci_nonprod"
	some path in required_denies
	not capabilities_of(entry.res, path) == {"deny"}
	msg := sprintf("[missing-deny] %s: a required deny is missing", [entry.res.address])
}

only_reads(allowed) if count(allowed - {"list", "read"}) == 0

app_environments := {"prod_app": "production", "staging_app": "staging"}

# The grant reads the secrets of one app in the environment of the role.
app_read(grant) if {
	env := app_environments[grant.role.kind]
	regex.match(sprintf(`^kv/(data|metadata)/[A-Za-z0-9_.-]+/%s/.+$`, [env]), grant.path)
	only_reads(grant.allowed)
}

deny contains msg if {
	some grant in grants
	grant.role.kind == "prod_app"
	not app_read(grant)
	msg := sprintf("[prod-grant] %s: a grant beyond reading production secrets", [grant.res.address])
}

deny contains msg if {
	some grant in grants
	grant.role.kind == "staging_app"
	not app_read(grant)
	msg := sprintf("[staging-grant] %s: a grant beyond reading staging secrets", [grant.res.address])
}

deny contains msg if {
	some grant in grants
	app_read(grant)
	lower(split(grant.path, "/")[2]) != grant.role.target
	msg := sprintf("[cross-app] %s: a grant on the secrets of another app", [grant.res.address])
}

staging_kv_capabilities := {"create", "delete", "list", "read", "update"}

ci_grant(grant) if {
	regex.match(`^kv/(data|metadata)/([A-Za-z0-9_.-]+|\+)/staging/.+$`, grant.path)
	count(grant.allowed - staging_kv_capabilities) == 0
}

ci_grant(grant) if {
	grant.path in {"sys/auth", "sys/mounts", "sys/mounts/*"}
	only_reads(grant.allowed)
}

deny contains msg if {
	some grant in grants
	grant.role.kind == "ci_nonprod"
	not ci_grant(grant)
	msg := sprintf("[ci-grant] %s: a grant beyond the staging secrets", [grant.res.address])
}

deny contains msg if {
	some grant in grants
	grant.role.kind == "raft_snapshot"
	not snapshot_grant(grant)
	msg := sprintf("[snapshot-grant] %s: a grant beyond reading a snapshot", [grant.res.address])
}

snapshot_grant(grant) if {
	grant.path == "sys/storage/raft/snapshot"
	count(grant.allowed - {"read"}) == 0
}

trigger_path(path) if {
	regex.match(`^kv/metadata/.+$`, path)
	not ".." in split(path, "/")
}

trigger_path(path) if path in {"sys/policies/acl", "sys/policies/acl/*"}

trigger_grant(grant) if {
	trigger_path(grant.path)
	only_reads(grant.allowed)
}

deny contains msg if {
	some grant in grants
	grant.role.kind == "snapshot_trigger"
	not trigger_grant(grant)
	msg := sprintf("[trigger-grant] %s: a grant beyond change detection", [grant.res.address])
}

batch_path(role) := sprintf("kv/data/backup/production/%s", [role.target]) if role.kind == "prod_backup"

batch_path(role) := sprintf("kv/data/ci/%s/monitoring", [role.target]) if role.kind == "ci_monitoring"

batch_grant(grant) if {
	grant.path == batch_path(grant.role)
	count(grant.allowed - {"read"}) == 0
}

deny contains msg if {
	some grant in grants
	grant.role.kind in {"ci_monitoring", "prod_backup"}
	not batch_grant(grant)
	msg := sprintf("[batch-grant] %s: a grant beyond the one secret of the role", [grant.res.address])
}
