// Out-of-band Cloudflare Worker watchdog for Infra3 (MOD-08, R-003, R-022).
// Handles v2 /heartbeat dead-man's switch, KV write budgeting (<= 652 puts/day at */5 + 300s),
// entrypoint suppression when the in-band runner proves delivery, /status, /outages,
// feishu_app cards, ALERT_WEBHOOK_URL mode, and Resend email escalation.
const MIN_HB_INTERVAL_SEC = 300;
const MAX_HB_CHANGES_PER_DAY = 24;
const SCHED_MIN_HB_INTERVAL_SEC = 43200;
const SCHED_MAX_HB_CHANGES_PER_DAY = 2;
const MAX_OUTAGES = 50;
const CRON_INTERVAL_SEC = 300;
const DEFAULT_PROD_HB_MAX_AGE_SEC = 900;
const TRIGGER_TYPES = ["probe", "evaluate", "run", "notify_test", "status"];

export default {
  async scheduled(_event, env, ctx) {
    ctx.waitUntil(runWatchdog(env, { mode: "cron", forceNotify: false, isManual: false }));
  },
  async fetch(request, env) {
    const url = new URL(request.url);
    if (url.pathname === "/health" && request.method === "GET") {
      return jsonResp(200, { ok: true });
    }
    if (url.pathname === "/heartbeat" && request.method === "POST") {
      return handleHeartbeat(request, env);
    }
    if (url.pathname === "/status" && request.method === "GET") {
      return handleStatus(request, env);
    }
    if (url.pathname === "/outages" && request.method === "GET") {
      return handleOutages(request, env);
    }
    if (url.pathname === "/" || url.pathname === "/probe" || url.pathname === "/trigger") {
      return handleTrigger(request, env, url);
    }
    return jsonResp(404, { error: "not_found" });
  },
};

function jsonResp(status, body) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "content-type": "application/json" },
  });
}

function timingSafeEq(a, b) {
  if (typeof a !== "string" || typeof b !== "string") return false;
  const maxLen = Math.max(a.length, b.length);
  let diff = a.length ^ b.length;
  for (let i = 0; i < maxLen; i++) {
    diff |= (a.charCodeAt(i) || 0) ^ (b.charCodeAt(i) || 0);
  }
  return diff === 0;
}

function requireBearer(request, expected) {
  if (!expected || typeof expected !== "string") return false;
  const actual = request.headers.get("Authorization") || "";
  return timingSafeEq(actual, `Bearer ${expected}`);
}

function parseJson(raw, fallback) {
  if (!raw || typeof raw !== "string") return fallback;
  try {
    return JSON.parse(raw);
  } catch {
    return fallback;
  }
}

function parseHeartbeats(env) {
  const list = parseJson(env.WATCHDOG_HEARTBEATS_JSON, []);
  if (!Array.isArray(list)) return [];
  return list.filter((h) => h && typeof h.name === "string" && typeof h.environment === "string");
}

function parseTargets(env) {
  const plain = String(env.WATCHDOG_TARGETS || "")
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean)
    .map((u) => ({ name: u, environment: "production", url: u, statuses: null, severity: "P0" }));
  const list = parseJson(env.WATCHDOG_TARGETS_JSON, null);
  if (!Array.isArray(list)) return plain;
  const listed = list
    .filter((t) => t && typeof t.url === "string")
    .map((t) => ({
      name: t.name || t.url,
      environment: t.environment || "production",
      url: t.url,
      statuses: Array.isArray(t.statuses) ? t.statuses : null,
      severity: t.severity || "P0",
      gated: t.gated !== false,
    }));
  return [...plain, ...listed];
}

// Staging has its own token, so no request hands the production one to a staging origin.
function accessHeaders(env, target) {
  if (target.gated === false) return {};
  const staging = target.environment === "staging";
  const id = staging ? env.CF_ACCESS_STAGING_CLIENT_ID : env.CF_ACCESS_CLIENT_ID;
  const secret = staging ? env.CF_ACCESS_STAGING_CLIENT_SECRET : env.CF_ACCESS_CLIENT_SECRET;
  return id && secret ? { "CF-Access-Client-Id": id, "CF-Access-Client-Secret": secret } : {};
}

// R-022: only production is an outage and only production reaches the production channel.
const isProduction = (alertId) => alertId.startsWith("production:");

function hbKvKey(environment, name) {
  return `hb:${environment}:${name}`;
}

function clampHbBudget(env, hbDef) {
  const isSched = hbDef.name === "ops-checks-scheduler";
  const rawInt = Number(
    hbDef.minWriteIntervalSeconds ?? env.WATCHDOG_HEARTBEAT_MIN_WRITE_INTERVAL_SECONDS ?? 300,
  );
  const rawChg = Number(
    hbDef.statusChangeWritesPerDay ?? env.WATCHDOG_HEARTBEAT_STATUS_CHANGE_WRITES_PER_DAY ?? 24,
  );
  const minInt = isSched ? SCHED_MIN_HB_INTERVAL_SEC : MIN_HB_INTERVAL_SEC;
  const maxChg = isSched ? SCHED_MAX_HB_CHANGES_PER_DAY : MAX_HB_CHANGES_PER_DAY;
  const intervalSec = Number.isFinite(rawInt) && rawInt >= minInt ? rawInt : minInt;
  const changesPerDay =
    Number.isFinite(rawChg) && rawChg >= 0 ? Math.min(rawChg, maxChg) : maxChg;
  return { intervalSec, changesPerDay };
}

function normalizeRoutes(routes) {
  if (!Array.isArray(routes) || routes.length > 32) return null;
  const out = [];
  for (const r of routes) {
    if (typeof r !== "string" || r.length > 64) return null;
    out.push(r);
  }
  return [...new Set(out)].sort();
}

async function handleHeartbeat(request, env) {
  if (!requireBearer(request, env.HEARTBEAT_TOKEN)) {
    return jsonResp(401, { error: "unauthorized" });
  }
  let body;
  try {
    body = await request.json();
  } catch {
    return jsonResp(400, { error: "invalid_json" });
  }
  const environment = String(body?.environment || "").trim();
  const name = String(body?.name || "").trim();
  const hbDef = parseHeartbeats(env).find((h) => h.environment === environment && h.name === name);
  if (!hbDef) {
    return jsonResp(404, { error: "unknown_heartbeat" });
  }
  if (!env.WATCHDOG_STATE) {
    return jsonResp(503, { error: "kv_unavailable" });
  }

  const nowMs = Date.now();
  const dayKey = new Date(nowMs).toISOString().slice(0, 10);
  const key = hbKvKey(environment, name);
  let prev = null;
  try {
    prev = parseJson(await env.WATCHDOG_STATE.get(key), null);
  } catch {
    prev = null;
  }

  const isLiveness = body?.liveness === true;
  const isV2 = Number(body?.schema) === 2;
  const incomingOk = isV2 ? (typeof body.ok === "boolean" ? body.ok : null) : null;
  const incomingRoutes = isV2 ? normalizeRoutes(body.failing_public_routes) : null;
  const detail = String(body?.detail || "").slice(0, 300);
  const rawDelivery = body?.last_delivery_ok_at;
  const lastDelivery =
    rawDelivery !== null && rawDelivery !== undefined && Number.isFinite(Number(rawDelivery))
      ? Number(rawDelivery)
      : prev?.last_delivery_ok_at ?? null;
  const summary =
    body?.summary && typeof body.summary === "object" ? body.summary : prev?.summary ?? null;
  const { intervalSec, changesPerDay } = clampHbBudget(env, hbDef);

  const prevVerdictOk = prev ? prev.ok ?? null : null;
  const prevRoutes =
    prev && Array.isArray(prev.failing_public_routes) ? prev.failing_public_routes : null;
  const verdictChanged =
    !isLiveness &&
    prev !== null &&
    (incomingOk !== prevVerdictOk ||
      JSON.stringify(incomingRoutes) !== JSON.stringify(prevRoutes));
  const ageSec = prev?.ts_ms ? (nowMs - Number(prev.ts_ms)) / 1000 : Infinity;
  const dayCount = prev?.write_day === dayKey ? Number(prev.change_writes || 0) : 0;

  let shouldWrite = false;
  let changeWrites = dayCount;
  if (!prev) {
    shouldWrite = true;
  } else if (isLiveness) {
    shouldWrite = ageSec >= intervalSec * 2;
  } else if (verdictChanged && dayCount < changesPerDay) {
    shouldWrite = true;
    changeWrites = dayCount + 1;
  } else if (ageSec >= intervalSec) {
    shouldWrite = true;
  }

  if (!shouldWrite) {
    return jsonResp(200, { ok: true, stored: false, reason: "budget_coalesced" });
  }

  const record = {
    schema: isV2 ? 2 : 1,
    environment,
    name,
    ok: isLiveness ? prevVerdictOk : incomingOk,
    failing_public_routes: isLiveness ? prevRoutes : incomingRoutes,
    detail: isLiveness ? String(prev?.detail || "").slice(0, 300) : detail,
    last_delivery_ok_at: lastDelivery,
    summary,
    ts_ms: nowMs,
    write_day: dayKey,
    change_writes: changeWrites,
  };
  try {
    await env.WATCHDOG_STATE.put(key, JSON.stringify(record));
    const effectiveOk = isLiveness ? prevVerdictOk : incomingOk;
    const hbMaxAge = Number(hbDef.maxAgeSeconds || DEFAULT_PROD_HB_MAX_AGE_SEC);
    // Best-effort clear on recovery; next cron tick converges if KV RMW races.
    if (effectiveOk !== false && (!prev || ageSec > hbMaxAge || (prev.ok === false && incomingOk === true))) {
      const st = parseJson(await env.WATCHDOG_STATE.get("watchdog:state"), null);
      if (st && st.active_alerts && typeof st.active_alerts === "object") {
        const nextAlerts = { ...st.active_alerts };
        let changed = false;
        const staleKey = `${environment}:${name}:heartbeat-stale`;
        if (staleKey in nextAlerts) {
          delete nextAlerts[staleKey];
          changed = true;
        }
        if (incomingOk === true) {
          const badKey = `${environment}:${name}:heartbeat-unhealthy`;
          if (badKey in nextAlerts) {
            delete nextAlerts[badKey];
            changed = true;
          }
        }
        if (changed) {
          await env.WATCHDOG_STATE.put(
            "watchdog:state",
            JSON.stringify({ ...st, active_alerts: nextAlerts }),
          );
        }
      }
    }
    return jsonResp(200, { ok: true, stored: true });
  } catch (err) {
    console.error(
      JSON.stringify({ event: "watchdog.heartbeat.error", key, err: String(err).slice(0, 120) }),
    );
    return jsonResp(200, { ok: false, stored: false, reason: "kv_write_failed" });
  }
}

async function buildStatusPayload(env) {
  const nowMs = Date.now();
  const maxAgeSec = Number(env.WATCHDOG_STATUS_MAX_AGE_SECONDS || 1200);
  const state = env.WATCHDOG_STATE
    ? parseJson(await env.WATCHDOG_STATE.get("watchdog:state"), {})
    : {};
  const lastRun = env.WATCHDOG_STATE
    ? parseJson(await env.WATCHDOG_STATE.get("watchdog:last-run"), null)
    : null;
  const runTs = Number(lastRun?.ts_ms || state.last_run_ms || 0);
  const ageSec = runTs ? Math.round((nowMs - runTs) / 1000) : null;
  const heartbeats = {};
  let anyHbUnknown = false;
  let anyHbFault = false;
  if (env.WATCHDOG_STATE) {
    for (const h of parseHeartbeats(env)) {
      const rec = parseJson(await env.WATCHDOG_STATE.get(hbKvKey(h.environment, h.name)), null);
      const hbMaxAge = Number(h.maxAgeSeconds || DEFAULT_PROD_HB_MAX_AGE_SEC);
      const hbAge = rec?.ts_ms ? Math.round((nowMs - Number(rec.ts_ms)) / 1000) : null;
      const triState =
        !rec || hbAge === null || hbAge > hbMaxAge
          ? "UNKNOWN"
          : rec.ok === false
            ? "FAULT"
            : rec.ok === true
              ? "OK"
              : "UNKNOWN";
      if (h.environment === "production") {
        if (triState === "UNKNOWN") anyHbUnknown = true;
        if (triState === "FAULT") anyHbFault = true;
      }
      heartbeats[`${h.environment}:${h.name}`] = rec
        ? {
            schema: rec.schema,
            ok: rec.ok,
            tri_state: triState,
            ts_ms: rec.ts_ms,
            age_sec: hbAge,
            detail: String(rec.detail || "").slice(0, 120),
            failing_public_routes: rec.failing_public_routes || [],
            summary: rec.summary || null,
          }
        : { tri_state: "UNKNOWN", ok: null, age_sec: null };
    }
  }
  const deliveryFailed = state.delivery_ok === false;
  const staleOrNeverRun = !runTs || ageSec === null || ageSec > maxAgeSec;
  const ok = !staleOrNeverRun && !deliveryFailed;
  const activeAlertsObj = state.active_alerts || {};
  const overallTriState =
    deliveryFailed || anyHbFault || Object.keys(activeAlertsObj).length > 0
      ? "FAULT"
      : staleOrNeverRun || anyHbUnknown
        ? "UNKNOWN"
        : "OK";
  return {
    ok,
    tri_state: overallTriState,
    last_run_ms: runTs || null,
    age_sec: ageSec,
    active_alerts: activeAlertsObj,
    suppressed: Array.isArray(lastRun?.suppressed) ? lastRun.suppressed : state.suppressed || [],
    open_outages: (state.outages || []).filter((o) => o.end === null).slice(-10),
    heartbeats,
  };
}

async function handleStatus(request, env) {
  if (!requireBearer(request, env.WATCHDOG_STATUS_TOKEN)) {
    return jsonResp(401, { error: "unauthorized" });
  }
  return jsonResp(200, await buildStatusPayload(env));
}

function parseBoolFlag(val) {
  return val === true || val === "true" || val === "1";
}

async function handleTrigger(request, env, url) {
  if (!requireBearer(request, env.WATCHDOG_AUTH_TOKEN || env.WATCHDOG_STATUS_TOKEN)) {
    return jsonResp(401, { error: "unauthorized" });
  }
  if (request.method !== "GET" && request.method !== "POST") {
    return jsonResp(405, { error: "method_not_allowed" });
  }
  let reqType = (url.searchParams.get("type") || "").trim();
  let target = (url.searchParams.get("target") || "").trim();
  let forceNotify = parseBoolFlag(url.searchParams.get("force_notify"));

  if (request.method === "POST") {
    const raw = (await request.text()).trim();
    if (raw) {
      let body;
      try {
        body = JSON.parse(raw);
      } catch {
        return jsonResp(400, { error: "invalid_json" });
      }
      if (!body || typeof body !== "object" || Array.isArray(body)) {
        return jsonResp(400, { error: "invalid_json" });
      }
      if (body.type !== undefined) reqType = String(body.type).trim();
      if (body.target !== undefined) target = String(body.target).trim();
      if (body.force_notify !== undefined) forceNotify = parseBoolFlag(body.force_notify);
    }
  }

  if (!reqType) {
    reqType = url.pathname === "/trigger" ? "evaluate" : "probe";
  }
  if (!TRIGGER_TYPES.includes(reqType)) {
    return jsonResp(400, {
      error: "unsupported_trigger_type",
      type: reqType,
      supported_types: TRIGGER_TYPES,
    });
  }
  if (reqType === "run" && target) {
    return jsonResp(400, { error: "run_requires_all_targets" });
  }
  if (reqType === "status") {
    return jsonResp(200, { type: "status", ...(await buildStatusPayload(env)) });
  }
  if (reqType === "notify_test") {
    const res = await sendTestAlert(env);
    return jsonResp(res.ok ? 200 : 502, { type: "notify_test", ...res });
  }
  if (reqType === "probe") {
    const result = await runWatchdog(env, { mode: "probe", targetFilter: target });
    if (result.notFound) {
      return jsonResp(404, { error: "unknown_target", target });
    }
    return jsonResp(result.failures.length === 0 ? 200 : 503, {
      type: "probe",
      checked: result.checked,
      failures: result.failures,
      suppressed: result.suppressed,
      notified: 0,
      delivery_ok: true,
    });
  }
  if (reqType === "evaluate") {
    const result = await runWatchdog(env, { mode: "evaluate", targetFilter: target });
    if (result.notFound) {
      return jsonResp(404, { error: "unknown_target", target });
    }
    return jsonResp(result.failures.length === 0 ? 200 : 503, {
      type: "evaluate",
      tri_state: result.tri_state,
      checked: result.checked,
      target_failures: result.target_failures,
      heartbeat_failures: result.heartbeat_failures,
      failures: result.failures,
      suppressed: result.suppressed,
      notified: 0,
      delivery_ok: true,
    });
  }
  const result = await runWatchdog(env, { mode: "cron", forceNotify, isManual: true });
  return jsonResp(result.failures.length === 0 ? 200 : 503, {
    type: "run",
    checked: result.checked,
    failures: result.failures,
    suppressed: result.suppressed,
    notified: result.notified,
    delivery_ok: result.delivery_ok,
  });
}

async function handleOutages(request, env) {
  if (!requireBearer(request, env.WATCHDOG_STATUS_TOKEN)) {
    return jsonResp(401, { error: "unauthorized" });
  }
  const state = env.WATCHDOG_STATE
    ? parseJson(await env.WATCHDOG_STATE.get("watchdog:state"), {})
    : {};
  return jsonResp(200, { outages: Array.isArray(state.outages) ? state.outages : [] });
}

function isSuppressedByHeartbeat(target, prodHb, nowMs, lastHealthyMs, prodHbMaxAgeSec) {
  if (!prodHb || prodHb.schema !== 2 || prodHb.ok === false) return false;
  const maxAgeMs = Number(prodHbMaxAgeSec || DEFAULT_PROD_HB_MAX_AGE_SEC) * 1000;
  if (!prodHb.ts_ms || nowMs - Number(prodHb.ts_ms) > maxAgeMs) return false;
  const routes = Array.isArray(prodHb.failing_public_routes) ? prodHb.failing_public_routes : [];
  if (!routes.includes(target.name) && !routes.includes(target.url)) return false;
  if (prodHb.last_delivery_ok_at === null || prodHb.last_delivery_ok_at === undefined) {
    return false;
  }
  const deliveredAtMs = Number(prodHb.last_delivery_ok_at) * 1000;
  if (!Number.isFinite(deliveredAtMs) || deliveredAtMs <= 0) return false;
  // Require recent delivery proof (<= 2 cron intervals) even if last_healthy has not refreshed.
  const recencyFloorMs = nowMs - CRON_INTERVAL_SEC * 2 * 1000;
  const healthyFloorMs = lastHealthyMs ? lastHealthyMs - CRON_INTERVAL_SEC * 1000 : recencyFloorMs;
  return deliveredAtMs >= Math.max(recencyFloorMs, healthyFloorMs);
}

async function runWatchdog(env, options) {
  const opts =
    typeof options === "boolean"
      ? { mode: options ? "cron" : "probe", forceNotify: false, isManual: false, targetFilter: "" }
      : {
          mode: options?.mode || "probe",
          forceNotify: options?.forceNotify === true,
          isManual: options?.isManual === true,
          targetFilter: String(options?.targetFilter || "").trim(),
        };
  const sendCronAlerts = opts.mode === "cron";
  const evalHeartbeats = opts.mode === "cron" || opts.mode === "evaluate";
  const nowMs = Date.now();
  const allTargets = parseTargets(env);
  const targets = opts.targetFilter
    ? allTargets.filter((t) => t.name === opts.targetFilter || t.url === opts.targetFilter)
    : allTargets;
  if (opts.targetFilter && targets.length === 0) {
    return { notFound: true, checked: 0, failures: [], suppressed: [], notified: 0 };
  }
  const hbDefs = parseHeartbeats(env);
  let kvState = {};
  let prevUrls = [];
  if (evalHeartbeats && env.WATCHDOG_STATE) {
    try {
      kvState = parseJson(await env.WATCHDOG_STATE.get("watchdog:state"), {}) || {};
      if (sendCronAlerts) {
        prevUrls = parseJson(await env.WATCHDOG_STATE.get("failing_urls"), []) || [];
      }
    } catch {
      kvState = {};
      prevUrls = [];
    }
  }

  const hbRecords = {};
  if (env.WATCHDOG_STATE) {
    for (const h of hbDefs) {
      try {
        hbRecords[`${h.environment}:${h.name}`] = parseJson(
          await env.WATCHDOG_STATE.get(hbKvKey(h.environment, h.name)),
          null,
        );
      } catch {
        hbRecords[`${h.environment}:${h.name}`] = null;
      }
    }
  }
  const prodHb = hbRecords["production:platform-alerting-probes"] || null;
  const prodHbDef = hbDefs.find(
    (h) => h.environment === "production" && h.name === "platform-alerting-probes",
  );
  const prodHbMaxAgeSec = Number(prodHbDef?.maxAgeSeconds || DEFAULT_PROD_HB_MAX_AGE_SEC);
  const streaks = { ...(kvState.streaks || {}) };
  const lastHealthy = { ...(kvState.last_healthy || {}) };
  const currentFailures = [];
  const suppressed = [];

  for (const t of targets) {
    const headers = accessHeaders(env, t);
    let failure = await probe(t.url, headers, t.statuses);
    if (failure) {
      const retryMs = Number(env.WATCHDOG_RETRY_MS ?? (hbDefs.length > 0 ? 0 : 5000));
      if (retryMs > 0) {
        await new Promise((done) => setTimeout(done, retryMs));
        failure = await probe(t.url, headers, t.statuses);
      }
    }
    if (failure) {
      if (isSuppressedByHeartbeat(t, prodHb, nowMs, lastHealthy[t.url], prodHbMaxAgeSec)) {
        suppressed.push(t.name);
        continue;
      }
      currentFailures.push({
        ...failure,
        id: `${t.environment}:${t.name}:entrypoint`,
        severity: t.severity,
      });
    } else {
      lastHealthy[t.url] = nowMs;
    }
  }

  const hbFailures = [];
  if (evalHeartbeats && hbDefs.length > 0) {
    for (const h of hbDefs) {
      if (h.environment !== "production") continue;
      const key = `${h.environment}:${h.name}`;
      const rec = hbRecords[key];
      const maxAgeSec = Number(h.maxAgeSeconds || DEFAULT_PROD_HB_MAX_AGE_SEC);
      const staleId = `${key}:heartbeat-stale`;
      const badId = `${key}:heartbeat-unhealthy`;
      if (!rec || !rec.ts_ms || (nowMs - Number(rec.ts_ms)) / 1000 > maxAgeSec) {
        const ageTxt = rec?.ts_ms
          ? `${Math.round((nowMs - Number(rec.ts_ms)) / 60000)}m`
          : "missing";
        hbFailures.push({
          id: staleId,
          url: key,
          error: `heartbeat_stale(${ageTxt})`,
          severity: h.severity || "P0",
        });
      }
      if (
        rec &&
        rec.schema === 2 &&
        rec.ok === false &&
        (nowMs - Number(rec.ts_ms)) / 1000 <= maxAgeSec
      ) {
        const nextStreak = Number(streaks[badId] || 0) + 1;
        if (sendCronAlerts) {
          streaks[badId] = nextStreak;
        }
        const alreadyActive = Boolean((kvState.active_alerts || {})[badId]);
        if (nextStreak >= 2 || (!sendCronAlerts && alreadyActive)) {
          hbFailures.push({
            id: badId,
            url: key,
            error: `pipeline_unhealthy(${String(rec.detail || "unknown").slice(0, 100)})`,
            severity: "P1",
          });
        }
      } else if (sendCronAlerts) {
        streaks[badId] = 0;
      }
    }
  }

  const allCurrent = [...currentFailures, ...hbFailures];
  if (!sendCronAlerts) {
    const triState =
      allCurrent.length > 0 || Object.keys(kvState.active_alerts || {}).length > 0
        ? "FAULT"
        : "OK";
    return {
      tri_state: triState,
      checked: targets.length,
      target_failures: currentFailures,
      heartbeat_failures: hbFailures,
      failures: allCurrent,
      suppressed,
      notified: 0,
      delivery_ok: true,
    };
  }

  const isOutage = allCurrent.some(
    (f) =>
      isProduction(f.id) &&
      (f.id === "production:platform-alerting-probes:heartbeat-stale" ||
        !f.id.includes("heartbeat")),
  );
  const prevSet = new Set(Array.isArray(prevUrls) ? prevUrls : []);
  const renotifyMs = Number(env.WATCHDOG_RENOTIFY_SECONDS || 21600) * 1000;
  const activeAlerts = { ...(kvState.active_alerts || {}) };
  const failures = opts.forceNotify
    ? allCurrent
    : allCurrent.filter((item) => {
        const prevAlert = activeAlerts[item.id];
        if (!prevSet.has(item.url) && !prevAlert) return true;
        if (prevAlert && nowMs - Number(prevAlert.last_sent_ms || 0) >= renotifyMs) return true;
        return false;
      });

  const pushed = failures.filter((f) => isProduction(f.id));
  let deliveryOk = true;
  let deliveryErr = null;
  let nextActive = activeAlerts;
  try {
    await sendAlert(env, pushed, allCurrent, prevUrls, sendCronAlerts);
    nextActive = {};
    for (const item of allCurrent) {
      const old = activeAlerts[item.id];
      const sentNow = failures.some((f) => f.id === item.id);
      nextActive[item.id] = {
        since_ms: old?.since_ms || nowMs,
        last_sent_ms: sentNow ? nowMs : old?.last_sent_ms || nowMs,
        detail: String(item.status ?? item.error ?? "fail").slice(0, 120),
        severity: item.severity || "P0",
      };
    }
  } catch (err) {
    deliveryOk = false;
    deliveryErr = String(err).slice(0, 120);
    console.error(JSON.stringify({ event: "watchdog.delivery.error", err: deliveryErr }));
  } finally {
    if (env.WATCHDOG_STATE) {
      const nextOutages = updateOutages(kvState.outages || [], isOutage, nowMs);
      const nextState = {
        ...kvState,
        last_run_ms: nowMs,
        delivery_ok: deliveryOk,
        streaks,
        last_healthy: lastHealthy,
        active_alerts: nextActive,
        suppressed,
        outages: nextOutages,
      };
      const transitioned =
        !deliveryOk ||
        JSON.stringify(nextState.active_alerts) !== JSON.stringify(kvState.active_alerts || {}) ||
        JSON.stringify(nextState.outages) !== JSON.stringify(kvState.outages || {}) ||
        JSON.stringify(nextState.streaks) !== JSON.stringify(kvState.streaks || {});
      const skipManualNoop =
        opts.isManual &&
        !transitioned &&
        !isOutage &&
        Boolean(kvState.last_run_ms) &&
        nowMs - Number(kvState.last_run_ms) < MIN_HB_INTERVAL_SEC * 1000;
      try {
        if (!skipManualNoop) {
          if (transitioned || !kvState.last_run_ms) {
            await env.WATCHDOG_STATE.put("watchdog:state", JSON.stringify(nextState));
          } else {
            await env.WATCHDOG_STATE.put(
              "watchdog:last-run",
              JSON.stringify({ ts_ms: nowMs, suppressed }),
            );
          }
          await recordOutage(env.WATCHDOG_STATE, isOutage, nowMs);
        }
      } catch {
        // KV write failure must not mask the alert outcome.
      }
    }
    if (env.WATCHDOG_DEADMAN_PING_URL) {
      const pingUrl = deliveryOk
        ? env.WATCHDOG_DEADMAN_PING_URL
        : `${env.WATCHDOG_DEADMAN_PING_URL.replace(/\/$/, "")}/fail`;
      try {
        await fetch(pingUrl, { method: "GET" });
      } catch {
        // External dead-man service catches missed pings.
      }
    }
  }

  return {
    checked: targets.length,
    failures: allCurrent,
    suppressed,
    notified: deliveryOk ? pushed.length : 0,
    delivery_ok: deliveryOk,
  };
}

function updateOutages(existing, down, nowMs) {
  const list = Array.isArray(existing) ? existing.slice(-MAX_OUTAGES) : [];
  const last = list[list.length - 1];
  const open = last && last.end === null;
  if (down && !open) {
    list.push({
      environment: "production",
      name: "platform-alerting-probes",
      start: nowMs,
      end: null,
    });
  } else if (!down && open) {
    list[list.length - 1] = { ...last, end: nowMs };
  }
  return list.slice(-MAX_OUTAGES);
}

async function sendAlert(env, failures, currentFailures, prevUrls, sendCronAlerts) {
  const mode = String(env.ALERT_DELIVERY_MODE || "").trim();
  let deliveredAny = false;
  if (failures.length > 0 && env.ALERT_WEBHOOK_URL) {
    await fetch(env.ALERT_WEBHOOK_URL, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        msg_type: "text",
        content: {
          text: [
            "[infra3] RED: watchdog cannot reach",
            ...failures.map((f) => `${f.url} (${f.status ?? f.error})`),
          ].join("\n"),
        },
      }),
    }).then(async (r) => {
      const reply = r.ok ? await r.json() : { code: `http_${r.status}` };
      if (reply.code !== 0) throw new Error(`webhook_rejected_${reply.code}`);
    });
    deliveredAny = true;
  }
  if (failures.length > 0 && env.FEISHU_APP_ID && env.FEISHU_APP_SECRET && env.FEISHU_CHAT_ID) {
    try {
      await sendFeishuAppCard(env, failures);
      deliveredAny = true;
    } catch (feishuErr) {
      await sendResendFallback(env, failures, feishuErr);
      throw feishuErr;
    }
  }
  if (failures.length > 0 && !deliveredAny) {
    throw new Error(`alert_channel_unconfigured(${mode || "none"})`);
  }
  const nextUrls = currentFailures.map((item) => item.url);
  if (
    sendCronAlerts &&
    env.WATCHDOG_STATE &&
    JSON.stringify(nextUrls) !== JSON.stringify(prevUrls || [])
  ) {
    await env.WATCHDOG_STATE.put("failing_urls", JSON.stringify(nextUrls));
  }
}

async function sendTestAlert(env) {
  const channels = [];
  try {
    if (env.ALERT_WEBHOOK_URL) {
      const r = await fetch(env.ALERT_WEBHOOK_URL, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          msg_type: "text",
          content: { text: "[infra3] INFO: watchdog manual notify_test ok" },
        }),
      });
      const reply = r.ok ? await r.json() : { code: `http_${r.status}` };
      if (reply.code !== 0) throw new Error(`webhook_rejected_${reply.code}`);
      channels.push("webhook");
    }
    if (env.FEISHU_APP_ID && env.FEISHU_APP_SECRET && env.FEISHU_CHAT_ID) {
      const apiBase = String(env.FEISHU_API_BASE || "https://open.feishu.cn").replace(/\/$/, "");
      const tokResp = await fetch(`${apiBase}/open-apis/auth/v3/tenant_access_token/internal`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ app_id: env.FEISHU_APP_ID, app_secret: env.FEISHU_APP_SECRET }),
      });
      const tokJson = tokResp.ok ? await tokResp.json() : { code: `http_${tokResp.status}` };
      if (tokJson.code !== 0 || !tokJson.tenant_access_token) {
        throw new Error(`feishu_token_${tokJson.code}`);
      }
      const card = {
        config: { wide_screen_mode: true },
        header: {
          title: { tag: "plain_text", content: "[infra3] Watchdog Channel Test (INFO)" },
          template: "blue",
        },
        elements: [
          {
            tag: "div",
            text: {
              tag: "lark_md",
              content:
                "**Kind:** `notify_test`\n" +
                "**Status:** Manual diagnostic delivery succeeded (no active fault).",
            },
          },
        ],
      };
      const msgResp = await fetch(`${apiBase}/open-apis/im/v1/messages?receive_id_type=chat_id`, {
        method: "POST",
        headers: {
          "content-type": "application/json",
          Authorization: `Bearer ${tokJson.tenant_access_token}`,
        },
        body: JSON.stringify({
          receive_id: env.FEISHU_CHAT_ID,
          msg_type: "interactive",
          content: JSON.stringify(card),
        }),
      });
      const msgJson = msgResp.ok ? await msgResp.json() : { code: `http_${msgResp.status}` };
      if (msgJson.code !== 0) throw new Error(`feishu_send_${msgJson.code}`);
      channels.push("feishu_app");
    }
    if (channels.length === 0) {
      return { ok: false, delivery_ok: false, channels, error: "alert_channel_unconfigured" };
    }
    return { ok: true, delivery_ok: true, channels };
  } catch (err) {
    return { ok: false, delivery_ok: false, channels, error: String(err).slice(0, 120) };
  }
}

async function sendFeishuAppCard(env, failures) {
  const apiBase = String(env.FEISHU_API_BASE || "https://open.feishu.cn").replace(/\/$/, "");
  const tokResp = await fetch(`${apiBase}/open-apis/auth/v3/tenant_access_token/internal`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ app_id: env.FEISHU_APP_ID, app_secret: env.FEISHU_APP_SECRET }),
  });
  const tokJson = tokResp.ok ? await tokResp.json() : { code: `http_${tokResp.status}` };
  if (tokJson.code !== 0 || !tokJson.tenant_access_token) {
    throw new Error(`feishu_token_${tokJson.code}`);
  }
  const lines = failures.map(
    (f) => `- \`${f.url}\` (${f.severity || "P0"}): ${f.status ?? f.error}`,
  );
  const card = {
    config: { wide_screen_mode: true },
    header: {
      title: { tag: "plain_text", content: "[infra3] Out-of-Band Watchdog Alert" },
      template: "red",
    },
    elements: [
      {
        tag: "div",
        text: {
          tag: "lark_md",
          content: [
            "**Level:** `P0/P1`",
            "**Env:** `production`",
            `**Symptom:**\n${lines.join("\n")}`,
            "**Next:** Inspect host via L1 rescue Tunnel/Tailscale and check Worker `/status`.",
          ].join("\n"),
        },
      },
    ],
  };
  const msgResp = await fetch(`${apiBase}/open-apis/im/v1/messages?receive_id_type=chat_id`, {
    method: "POST",
    headers: {
      "content-type": "application/json",
      Authorization: `Bearer ${tokJson.tenant_access_token}`,
    },
    body: JSON.stringify({
      receive_id: env.FEISHU_CHAT_ID,
      msg_type: "interactive",
      content: JSON.stringify(card),
    }),
  });
  const msgJson = msgResp.ok ? await msgResp.json() : { code: `http_${msgResp.status}` };
  if (msgJson.code !== 0) throw new Error(`feishu_send_${msgJson.code}`);
}

async function sendResendFallback(env, failures, feishuErr) {
  if (!(env.RESEND_API_KEY && env.ALERT_EMAIL_TO && env.ALERT_EMAIL_FROM)) {
    console.error(JSON.stringify({ event: "watchdog.delivery.escalation_unavailable" }));
    return;
  }
  const text = [
    "[infra3] Out-of-band watchdog alert (Feishu delivery failed)",
    `Feishu error: ${String(feishuErr).slice(0, 120)}`,
    ...failures.map((f) => `${f.url} (${f.status ?? f.error})`),
  ].join("\n");
  try {
    const emailResp = await fetch("https://api.resend.com/emails", {
      method: "POST",
      headers: {
        "content-type": "application/json",
        Authorization: `Bearer ${env.RESEND_API_KEY}`,
      },
      body: JSON.stringify({
        from: env.ALERT_EMAIL_FROM,
        to: [env.ALERT_EMAIL_TO],
        subject: "[infra3] RED: Watchdog Alert (Feishu Fallback)",
        text,
      }),
    });
    if (!emailResp.ok) {
      console.error(
        JSON.stringify({ event: "watchdog.delivery.email_rejected", status: emailResp.status }),
      );
    }
  } catch (err) {
    console.error(
      JSON.stringify({ event: "watchdog.delivery.email_error", err: String(err).slice(0, 120) }),
    );
  }
}

async function probe(url, headers, expectedStatuses) {
  try {
    const resp = await fetch(url, {
      method: "GET",
      headers,
      redirect: "manual",
      cf: { cacheTtl: 0 },
    });
    const ok =
      Array.isArray(expectedStatuses) && expectedStatuses.length > 0
        ? expectedStatuses.includes(resp.status)
        : resp.status >= 200 && resp.status < 300;
    return ok ? null : { url, status: resp.status };
  } catch (err) {
    return { url, error: String(err) };
  }
}

// Append each finished outage to the "incidents" key, one JSON object per line (R-003).
async function recordOutage(kv, down, nowMs) {
  const since = await kv.get("outage_since_ms");
  if (down && !since) {
    await kv.put("outage_since_ms", String(nowMs));
  } else if (!down && since) {
    const timestamp = new Date(Number(since)).toISOString();
    const saved = (await kv.get("incidents")) ?? "";
    const line = JSON.stringify({
      timestamp,
      duration_minutes: Math.round((nowMs - Number(since)) / 60000),
    });
    if (!saved.includes(timestamp)) await kv.put("incidents", `${saved}${line}\n`);
    await kv.delete("outage_since_ms");
  }
}
