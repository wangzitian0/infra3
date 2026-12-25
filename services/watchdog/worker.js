// Out-of-band Cloudflare Worker watchdog for Infra3 (MOD-08, R-003, R-022).
// Authenticates probes with Cloudflare Access service-token headers, treats 3xx/4xx/5xx as failures,
// and deduplicates Cron alerts across state transitions when WATCHDOG_STATE KV is bound.
export default {
  async scheduled(_event, env, ctx) {
    ctx.waitUntil(runWatchdog(env, true));
  },
  async fetch(_request, env) {
    const result = await runWatchdog(env, false);
    return new Response(JSON.stringify(result), {
      status: result.failures.length === 0 ? 200 : 503,
      headers: { "content-type": "application/json" },
    });
  },
};

async function runWatchdog(env, dedupeTransitions) {
  const rawTargets = env.WATCHDOG_TARGETS || "";
  const targets = rawTargets
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean);
  const probeHeaders = {};
  if (env.CF_ACCESS_CLIENT_ID && env.CF_ACCESS_CLIENT_SECRET) {
    probeHeaders["CF-Access-Client-Id"] = env.CF_ACCESS_CLIENT_ID;
    probeHeaders["CF-Access-Client-Secret"] = env.CF_ACCESS_CLIENT_SECRET;
  }
  const currentFailures = [];
  for (const url of targets) {
    try {
      const resp = await fetch(url, {
        method: "GET",
        headers: probeHeaders,
        redirect: "manual",
        cf: { cacheTtl: 0 },
      });
      if (resp.status < 200 || resp.status >= 300) {
        currentFailures.push({ url, status: resp.status });
      }
    } catch (err) {
      currentFailures.push({ url, error: String(err) });
    }
  }

  let failures = currentFailures;
  if (dedupeTransitions && env.WATCHDOG_STATE) {
    let prevUrls = [];
    try {
      const rawPrev = await env.WATCHDOG_STATE.get("failing_urls");
      if (rawPrev) prevUrls = JSON.parse(rawPrev);
    } catch {
      prevUrls = [];
    }
    const prevSet = new Set(Array.isArray(prevUrls) ? prevUrls : []);
    failures = currentFailures.filter((item) => !prevSet.has(item.url));
    await env.WATCHDOG_STATE.put(
      "failing_urls",
      JSON.stringify(currentFailures.map((item) => item.url)),
    );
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
  return { checked: targets.length, failures: currentFailures, notified: failures.length };
}
