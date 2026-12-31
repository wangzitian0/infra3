# stacks/20-platform: SigNoz, OpenPanel and Homer on data00 (R-016).
package main

import data.lib.dokploy
import data.lib.plan

deny contains msg if {
	plan.empty_plan
	msg := "[empty-plan] stacks/20-platform plan holds no resource and no change"
}

deny contains msg if some msg in dokploy.resource_errors

deny contains msg if some msg in dokploy.payload_errors

deny contains msg if some msg in dokploy.yaml_errors

# These four were once plain environment values; they come from OpenBao now.
legacy_plaintext_envs := {
	"ANALYTICS_COOKIE_SECRET",
	"ANALYTICS_PG_PASSWORD",
	"ANALYTICS_REDIS_PASSWORD",
	"SIGNOZ_JWT_SECRET",
}

deny contains msg if {
	some res in dokploy.composes
	declared := dokploy.env_keys(res) | dokploy.service_env_keys(res)
	some key in legacy_plaintext_envs & declared
	msg := sprintf("[legacy-env] %s: legacy plaintext env %s", [res.address, key])
}
