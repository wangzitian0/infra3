# The outside watchdog and the public routes of stacks/10-base (R-008, R-022).
package main

import data.lib.plan

# The longest detection the plan may configure: the operator recovery budget of 1800s less the
# 600s a person needs to intercept. tests/test_plan_policy_10_base.py ties it to the priors.
detect_budget_sec := 1200

watchdogs contains res if {
	some res in plan.resources
	res.type == "cloudflare_workers_script"
	res.name == "watchdog"
	res.values.script_name == "infra3-watchdog"
}

deny contains msg if {
	not plan.empty_plan
	count(watchdogs) == 0
	msg := "[watchdog-script] plan holds no infra3-watchdog Worker script"
}

has_database if {
	some res in plan.resources
	res.type == "cloudflare_d1_database"
}

deny contains msg if {
	not plan.empty_plan
	not has_database
	msg := "[watchdog-database] plan holds no D1 database for the watchdog"
}

bindings(res) := [binding |
	is_array(res.values.bindings)
	some binding in res.values.bindings
	is_object(binding)
]

database_bound(res) if {
	some binding in bindings(res)
	binding.type == "d1"
	binding.name == "WATCHDOG_DB"
}

deny contains msg if {
	some res in watchdogs
	not database_bound(res)
	msg := sprintf("[watchdog-binding] %s: WATCHDOG_DB is not bound to D1", [res.address])
}

# Seconds between two runs, for the three forms of schedule the Worker is given. A step of zero
# counts as one minute.
cron_seconds(expr) := 60 * max({1, to_number(digits)}) if {
	found := regex.find_all_string_submatch_n(`^\*/0*([0-9]+)\s+\*\s+\*\s+\*\s+\*$`, expr, 1)
	digits := found[0][1]
}

cron_seconds(expr) := 3600 if regex.match(`^[0-9]+\s+\*\s+\*\s+\*\s+\*$`, expr)

cron_seconds(expr) := 86400 if regex.match(`^[0-9]+\s+[0-9]+\s+\*\s+\*\s+\*$`, expr)

cron_periods := {cron_seconds(trim_space(schedule.cron)) |
	some res in plan.resources
	res.type == "cloudflare_workers_cron_trigger"
	res.name == "watchdog"
	some schedule in res.values.schedules
	is_string(schedule.cron)
}

deny contains msg if {
	not plan.empty_plan
	count(cron_periods) == 0
	msg := "[watchdog-cron] plan holds no valid cron trigger for the watchdog"
}

# The text of the last binding of a name, and `[]` where there is none.
binding_text(res, name) := text_of(found[count(found) - 1]) if {
	found := [binding | some binding in bindings(res); binding.name == name]
	count(found) > 0
}

binding_text(res, name) := "[]" if {
	count([binding | some binding in bindings(res); binding.name == name]) == 0
}

text_of(binding) := "[]" if object.get(binding, "text", null) in {null, ""}

text_of(binding) := sprintf("%v", [binding.text]) if {
	not object.get(binding, "text", null) in {null, ""}
}

# --- public routes ---

route_targets_text(res) := binding_text(res, "WATCHDOG_TARGETS_JSON")

target_list(text) if is_array(json.unmarshal(text))

target_list(text) if is_object(json.unmarshal(text))

target_list(text) if is_string(json.unmarshal(text))

deny contains msg if {
	some res in watchdogs
	not target_list(route_targets_text(res))
	msg := sprintf("[watchdog-targets] %s: WATCHDOG_TARGETS_JSON is not a JSON list", [res.address])
}

# The host name of an absolute or scheme-relative URL, lower case, without user or port.
hostname(url) := host if {
	found := regex.find_all_string_submatch_n(`^(?:[A-Za-z][A-Za-z0-9+.-]*:)?//([^/?#]*)`, url, 1)
	host := lower(split(regex.replace(found[0][1], `^.*@`, ""), ":")[0])
	host != ""
}

watched := {hostname(target.url) |
	some res in watchdogs
	probes := json.unmarshal(route_targets_text(res))
	is_array(probes)
	some target in probes
	is_string(target.url)
}

# The planned DNS record of every public route: its key and its host name.
route_hosts contains [key, host, res.address] if {
	some res in plan.resources
	res.type == "cloudflare_dns_record"
	res.name == "tunnel_cnames"
	some key in indexes(res.address)
	key in data.public_routes
	host := sprintf("%v", [object.get(res.values, "name", "")])
}

gated_hosts contains res.values.domain if {
	some res in plan.resources
	res.type == "cloudflare_zero_trust_access_application"
	res.name == "browser_endpoints"
}

route_env(key) := concat(":", array.slice(split(key, ":"), 1, count(split(key, ":"))))

route_spec(key) := object.get(data.apps, split(key, ":")[0], {}) if route_env(key) != ""

route_spec(key) := object.get(data.shared, key, {}) if route_env(key) == ""

declared_access(key) := object.get(route_spec(key), "access", "human")

route_access(key) := "public" if route_env(key) == "ingest"

route_access(key) := "human" if route_env(key) == "staging"

route_access(key) := declared_access(key) if not route_env(key) in {"ingest", "staging"}

deny contains msg if {
	some [key, host, address] in route_hosts
	route_access(key) != "public"
	not host in gated_hosts
	msg := sprintf("[ungated-route] %s: public route without an Access application", [address])
}

deny contains msg if {
	count(watchdogs) > 0
	some [_, host, address] in route_hosts
	not host in watched
	msg := sprintf("[unwatched-route] %s: public route without a watchdog target", [address])
}

# --- heartbeats ---

heartbeats(res) := json.unmarshal(binding_text(res, "WATCHDOG_HEARTBEATS_JSON"))

# Entries with a name; a list that is not one, or is not JSON, leaves the defaults in force.
named_sources(res) := [source |
	is_array(heartbeats(res))
	some source in heartbeats(res)
	is_object(source)
	not object.get(source, "name", null) in {null, false, "", 0}
]

natural(value) if {
	is_number(value)
	value >= 0
	floor(value) == value
}

numeric_fields := {"intervalSeconds", "missMultiplier", "maxAgeSeconds"}

# The Worker reads `"15m"` as NaN, so such a source would never go stale.
deny contains msg if {
	some res in watchdogs
	some source in named_sources(res)
	some field in numeric_fields
	field in object.keys(source)
	not natural(source[field])
	msg := sprintf("[watchdog-heartbeats] %s: %s is not a non-negative integer", [res.address, field])
}

# `180.0` and `1.8e2` are not integers to the Worker's other readers, though OPA rounds them away.
deny contains msg if {
	some res in watchdogs
	text := binding_text(res, "WATCHDOG_HEARTBEATS_JSON")
	regex.match(`"(intervalSeconds|missMultiplier|maxAgeSeconds)"\s*:\s*-?[0-9]+[.eE]`, text)
	msg := sprintf("[watchdog-heartbeats] %s: a heartbeat number is written as a decimal", [res.address])
}

production_sources(res) := [source |
	some source in named_sources(res)
	source.name == "platform-alerting-probes"
]

# How old the production heartbeat may grow: the last entry of its name decides.
max_age(res) := 900 if count(production_sources(res)) == 0

max_age(res) := source_max_age(sources[count(sources) - 1]) if {
	sources := production_sources(res)
	count(sources) > 0
}

source_max_age(source) := source.maxAgeSeconds if "maxAgeSeconds" in object.keys(source)

source_max_age(source) := derived_max_age(source) if not "maxAgeSeconds" in object.keys(source)

window(source) := object.get(source, "intervalSeconds", 0) * object.get(source, "missMultiplier", 0)

derived_max_age(source) := window(source) if window(source) > 0

derived_max_age(source) := 900 if window(source) == 0

deny contains msg if {
	some res in watchdogs
	age := max_age(res)
	is_number(age)
	age > 0
	max(cron_periods) + age > detect_budget_sec
	msg := sprintf("[detect-budget] %s: a silent production heartbeat is seen too late", [res.address])
}
