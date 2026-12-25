// Out-of-band Cloudflare Worker watchdog for Infra3 (MOD-08, R-003, R-022).
// Authenticates probes with Cloudflare Access service-token headers, treats 3xx/4xx/5xx as failures,
// and deduplicates Cron alerts across state transitions only after webhook delivery succeeds.
export default {
  async scheduled(_event, env, ctx) {
    ctx.waitUntil(runWatchdog(env, true));
  },
  async fetch(request, env) {
    if (env.WATCHDOG_AUTH_TOKEN) {
      const auth = request.headers.get("Authorization") || "";
      if (auth !== `Bearer ${env.WATCHDOG_AUTH_TOKEN}`) {
        return new Response(JSON.stringify({ error: "unauthorized" }), {
          status: 401,
          headers: { "content-type": "application/json" },
        });
      }
    }
    const result = await runWatchdog(env, false);
    return new Response(JSON.stringify(result), {
      status: result.failures.length === 0 ? 200 : 503,
      headers: { "content-type": "application/json" },
    });
  },
};

async function runWatchdog(env, sendCronAlerts) {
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

  let failures = [];
  if (sendCronAlerts) {
    failures = currentFailures;
    if (env.WATCHDOG_STATE) {
      let prevUrls = [];
      try {
        const rawPrev = await env.WATCHDOG_STATE.get("failing_urls");
        if (rawPrev) prevUrls = JSON.parse(rawPrev);
      } catch {
        prevUrls = [];
      }
      const prevSet = new Set(Array.isArray(prevUrls) ? prevUrls : []);
      failures = currentFailures.filter((item) => !prevSet.has(item.url));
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
    }).then((r) => {
      if (!r.ok) throw new Error(`webhook_http_${r.status}`);
    });
  }

  if (sendCronAlerts && env.WATCHDOG_STATE) {
    await env.WATCHDOG_STATE.put(
      "failing_urls",
      JSON.stringify(currentFailures.map((item) => item.url)),
    );
  }
  return { checked: targets.length, failures: currentFailures, notified: failures.length };
}
