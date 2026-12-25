// Minimal out-of-band Cloudflare Worker watchdog for Infra3 (MOD-08, R-003).
// Checks configured health URLs via Cron Trigger and notifies ALERT_WEBHOOK_URL on failure.
export default {
  async scheduled(_event, env, ctx) {
    ctx.waitUntil(runWatchdog(env));
  },
  async fetch(_request, env) {
    const result = await runWatchdog(env);
    return new Response(JSON.stringify(result), {
      status: result.failures.length === 0 ? 200 : 503,
      headers: { "content-type": "application/json" },
    });
  },
};

async function runWatchdog(env) {
  const rawTargets = env.WATCHDOG_TARGETS || "";
  const targets = rawTargets
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean);
  const failures = [];
  for (const url of targets) {
    try {
      const resp = await fetch(url, { method: "GET", cf: { cacheTtl: 0 } });
      if (resp.status >= 400 && resp.status !== 403 && resp.status !== 302) {
        failures.push({ url, status: resp.status });
      }
    } catch (err) {
      failures.push({ url, error: String(err) });
    }
  }
  if (failures.length > 0 && env.ALERT_WEBHOOK_URL) {
    await fetch(env.ALERT_WEBHOOK_URL, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        service: "infra3-watchdog",
        status: "RED",
        failures,
        timestamp: new Date().toISOString(),
      }),
    });
  }
  return { checked: targets.length, failures };
}
