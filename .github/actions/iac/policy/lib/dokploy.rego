# Rules common to the stacks that deploy through modules/stack. A stack picks them up by name.
package lib.dokploy

import data.lib.plan

module_types := {
	"dokploy_compose",
	"dokploy_deployment",
	"dokploy_domain",
	"dokploy_environment",
	"dokploy_project",
	"dokploy_server",
	"dokploy_ssh_key",
	"tls_private_key",
}

composes contains res if {
	some res in plan.resources
	res.type == "dokploy_compose"
}

resource_errors contains msg if {
	some res in plan.resources
	not res.type in module_types
	msg := sprintf("[resource-type] %s: unexpected resource type %s", [res.address, res.type])
}

resource_errors contains msg if {
	some res in plan.resources
	res.type in module_types
	not startswith(res.address, "module.")
	msg := sprintf("[outside-module] %s: dokploy resource outside module stack", [res.address])
}

# The compose payload is `raw.compose_file` plus the `env` map, and nothing else.
payload_errors contains msg if {
	some res in composes
	"compose_file_content" in object.keys(res.values)
	msg := sprintf("[content-attribute] %s: unsupported compose_file_content", [res.address])
}

payload_errors contains msg if {
	some res in composes
	some source in ["git", "github", "gitlab", "gitea", "bitbucket"]
	is_object(res.values[source])
	count(res.values[source]) > 0
	msg := sprintf("[other-source] %s: unsupported compose source %s", [res.address, source])
}

payload_errors contains msg if {
	some res in composes
	not is_object(object.get(res.values, "raw", null))
	msg := sprintf("[raw-block] %s: missing or invalid raw block", [res.address])
}

payload_errors contains msg if {
	some res in composes
	is_object(res.values.raw)
	not compose_file(res)
	msg := sprintf("[compose-file] %s: missing or empty raw.compose_file", [res.address])
}

compose_file(res) := text if {
	text := res.values.raw.compose_file
	is_string(text)
	trim_space(text) != ""
}

payload_errors contains msg if {
	some res in composes
	"env" in res.unknown
	msg := sprintf("[unknown-env] %s: env map is unknown until apply", [res.address])
}

payload_errors contains msg if {
	some res in composes
	not "env" in res.unknown
	env := object.get(res.values, "env", null)
	env != null
	not _string_map(env)
	msg := sprintf("[env-type] %s: env is not a map of strings", [res.address])
}

_string_map(env) if {
	is_object(env)
	every value in env {
		_string_or_null(value)
	}
}

_string_or_null(value) if is_string(value)

_string_or_null(value) if value == null

env_keys(res) := {key | some key, _ in res.values.env} if is_object(res.values.env)

env_keys(res) := set() if not is_object(object.get(res.values, "env", null))

# A duplicate key is refused by the wrapper (yamllint); OPA's YAML reader keeps the last one.
yaml_errors contains msg if {
	some res in composes
	text := compose_file(res)
	not _parses(text)
	msg := sprintf("[yaml-syntax] %s: compose file is not valid YAML", [res.address])
}

yaml_errors contains msg if {
	some res in composes
	doc := yaml.unmarshal(compose_file(res))
	not is_object(doc)
	msg := sprintf("[yaml-root] %s: compose file is not a mapping", [res.address])
}

_parses(text) if _ = yaml.unmarshal(text)

# OPA reads the first document only, so a second one would go unread. A `---` at the start of a
# line is always a marker: one may open the file, no other line may hold one. A second document
# that follows `...` without `---` is already refused as invalid YAML.
yaml_errors contains msg if {
	some res in composes
	body := regex.replace(compose_file(res), `^\x{FEFF}?(([ \t]*(#[^\r\n]*)?|%[^\r\n]*)\r?\n)*---`, "")
	regex.match(`(^|[\n\r\x{85}\x{2028}\x{2029}])---([ \t\n\r\x{85}\x{2028}\x{2029}]|$)`, body)
	msg := sprintf("[yaml-documents] %s: compose file holds more than one document", [res.address])
}

# Every environment key that a service of the compose file declares.
service_env_keys(res) := {key |
	doc := yaml.unmarshal(compose_file(res))
	some service in doc.services
	some key in _declared(service.environment)
}

_declared(env) := {key | some key, _ in env} if is_object(env)

_declared(env) := {trim_space(split(item, "=")[0]) |
	some item in env
	is_string(item)
	trim_space(item) != ""
} if {
	is_array(env)
}
