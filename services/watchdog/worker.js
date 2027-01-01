// Out-of-band Cloudflare Worker watchdog for Infra3 (MOD-08, R-003, R-022).
// Backed by a 3-table Cloudflare D1 database: heartbeats, sla_hourly (WITHOUT ROWID), schedules.
// Handles v2 /heartbeat dead-man's switch, hourly SLA bucket accounting, weekly email liveness
// heartbeat, entrypoint suppression when the in-band runner proves delivery, /status, /outages,
// feishu_app cards, ALERT_WEBHOOK_URL mode, and Resend email escalation.
const CRON_INTERVAL_SEC = 300;
const DEFAULT_PROD_HB_INTERVAL_SEC = 60;
const DEFAULT_PROD_HB_MISS_MULT = 3;
const DEFAULT_PROD_HB_MAX_AGE_SEC = 180;
const DEFAULT_SCHED_HB_INTERVAL_SEC = 86400;
const DEFAULT_SCHED_HB_MAX_AGE_SEC = 93600;
const OUTAGE_RETENTION_MS = 400 * 86400 * 1000;
const EMAIL_HEARTBEAT_PERIOD_SEC = 604800;
const EMAIL_DAILY_SEND_CAP = 100;
const MANUAL_COALESCE_MS = 300 * 1000;
const TRIGGER_TYPES = ["probe", "evaluate", "run", "notify_test", "email_heartbeat", "status"];

const SCHEDULE_SEEDS = [
  ["daily_report", 86400],
  ["weekly_report", 604800],
  ["monthly_report", 2592000],
  ["weekly_email_heartbeat", EMAIL_HEARTBEAT_PERIOD_SEC],
];

const INITIALIZED_DBS = new WeakSet();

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
    if (url.pathname === "/sla-export" && request.method === "GET") {
      return handleSlaExport(request, env, url);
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

function hbIntervalSec(hbDef) {
  const raw = Number(hbDef?.intervalSeconds);
  if (Number.isFinite(raw) && raw >= 1) return Math.floor(raw);
  return hbDef?.name === "ops-checks-scheduler"
    ? DEFAULT_SCHED_HB_INTERVAL_SEC
    : DEFAULT_PROD_HB_INTERVAL_SEC;
}

function hbMissLimit(hbDef) {
  const raw = Number(hbDef?.missMultiplier);
  if (Number.isFinite(raw) && raw >= 1) return Math.floor(raw);
  return DEFAULT_PROD_HB_MISS_MULT;
}

function hbMaxAgeSec(hbDef) {
  const raw = Number(hbDef?.maxAgeSeconds);
  if (Number.isFinite(raw) && raw >= 1) return Math.floor(raw);
  return hbDef?.name === "ops-checks-scheduler"
    ? DEFAULT_SCHED_HB_MAX_AGE_SEC
    : DEFAULT_PROD_HB_MAX_AGE_SEC;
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
      healthBody: t.health_body === true,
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

function normalizeRoutes(routes) {
  if (!Array.isArray(routes) || routes.length > 32) return null;
  const out = [];
  for (const r of routes) {
    if (typeof r !== "string" || r.length > 64) return null;
    out.push(r);
  }
  return [...new Set(out)].sort();
}

function rowToHbObj(row) {
  if (!row) return null;
  const ok = row.last_ok === 1 ? true : row.last_ok === 0 ? false : null;
  const routes = parseJson(row.routes_json, []);
  const lastSeenSec = Number(row.last_seen_sec || 0);
  return {
    schema: Number(row.schema_ver || 1),
    environment: row.environment,
    name: row.name,
    ok,
    failing_public_routes: Array.isArray(routes) ? routes : [],
    detail: String(row.detail || ""),
    last_delivery_ok_at:
      row.last_delivery_ok_at === null || row.last_delivery_ok_at === undefined
        ? null
        : Number(row.last_delivery_ok_at),
    summary: row.summary_json ? parseJson(row.summary_json, null) : null,
    last_seen_sec: lastSeenSec,
    ts_ms: lastSeenSec * 1000,
  };
}

async function initSchema(db, nowSec) {
  if (!db || INITIALIZED_DBS.has(db)) return;
  await db.batch([
    db.prepare(
      "CREATE TABLE IF NOT EXISTS heartbeats (" +
        "source TEXT PRIMARY KEY, " +
        "environment TEXT NOT NULL, " +
        "name TEXT NOT NULL, " +
        "schema_ver INTEGER NOT NULL, " +
        "interval_sec INTEGER NOT NULL, " +
        "miss_limit INTEGER NOT NULL, " +
        "max_age_sec INTEGER NOT NULL, " +
        "last_seen_sec INTEGER NOT NULL, " +
        "last_ok INTEGER, " +
        "last_delivery_ok_at INTEGER, " +
        "detail TEXT NOT NULL DEFAULT '', " +
        "routes_json TEXT NOT NULL DEFAULT '[]', " +
        "summary_json TEXT)",
    ),
    db.prepare(
      "CREATE TABLE IF NOT EXISTS sla_hourly (" +
        "source TEXT NOT NULL, " +
        "hour_bucket INTEGER NOT NULL, " +
        "expected INTEGER NOT NULL, " +
        "received INTEGER NOT NULL, " +
        "healthy INTEGER NOT NULL, " +
        "PRIMARY KEY (source, hour_bucket)) WITHOUT ROWID",
    ),
    db.prepare(
      "CREATE TABLE IF NOT EXISTS schedules (" +
        "name TEXT PRIMARY KEY, " +
        "period_sec INTEGER NOT NULL, " +
        "last_sent_sec INTEGER NOT NULL, " +
        "meta_json TEXT NOT NULL DEFAULT '{}')",
    ),
  ]);
  const seeds = SCHEDULE_SEEDS.map(([name, periodSec]) =>
    db
      .prepare(
        "INSERT OR IGNORE INTO schedules (name, period_sec, last_sent_sec, meta_json) " +
          "VALUES (?, ?, ?, '{}')",
      )
      .bind(name, periodSec, name === "weekly_email_heartbeat" ? nowSec : 0),
  );
  seeds.push(
    db
      .prepare(
        "INSERT OR IGNORE INTO schedules (name, period_sec, last_sent_sec, meta_json) " +
          "VALUES ('watchdog_cron', ?, 0, ?)",
      )
      .bind(CRON_INTERVAL_SEC, JSON.stringify({ bootstrapped_sec: nowSec })),
  );
  await db.batch(seeds);
  INITIALIZED_DBS.add(db);
}

async function hasSchema(db) {
  if (!db) return false;
  try {
    const row = await db
      .prepare(
        "SELECT COUNT(*) AS n FROM sqlite_master WHERE type='table' " +
          "AND name IN ('heartbeats','sla_hourly','schedules')",
      )
      .first();
    return Number(row?.n || 0) === 3;
  } catch {
    return false;
  }
}

async function readCronMeta(db) {
  const row = await db
    .prepare("SELECT period_sec, last_sent_sec, meta_json FROM schedules WHERE name = ?")
    .bind("watchdog_cron")
    .first();
  if (!row) return { row: null, meta: {} };
  const parsed = parseJson(row.meta_json, {});
  return { row, meta: parsed && typeof parsed === "object" ? parsed : {} };
}

async function writeCronMeta(db, lastSentSec, meta) {
  await db
    .prepare(
      "INSERT INTO schedules (name, period_sec, last_sent_sec, meta_json) VALUES (?, ?, ?, ?) " +
        "ON CONFLICT(name) DO UPDATE SET last_sent_sec = excluded.last_sent_sec, " +
        "meta_json = excluded.meta_json",
    )
    .bind("watchdog_cron", CRON_INTERVAL_SEC, lastSentSec, JSON.stringify(meta))
    .run();
}

async function handleHeartbeat(request, env) {
  // The storage machine reports with its own secret: it cannot report for another source, and the
  // shared token never goes onto it.
  const tokenOf = (source) =>
    source === "storage-backup" ? env.STORAGE_BACKUP_HEARTBEAT_TOKEN : env.HEARTBEAT_TOKEN;
  if (!["storage-backup", ""].some((source) => requireBearer(request, tokenOf(source)))) {
    return jsonResp(401, { error: "unauthorized" }); // before the body is read
  }
  let body;
  try {
    body = await request.json();
  } catch {
    return jsonResp(400, { error: "invalid_json" });
  }
  const environment = String(body?.environment || "").trim();
  const name = String(body?.name || "").trim();
  if (!requireBearer(request, tokenOf(name))) {
    return jsonResp(401, { error: "unauthorized" });
  }
  const hbDef = parseHeartbeats(env).find((h) => h.environment === environment && h.name === name);
  if (!hbDef) {
    return jsonResp(404, { error: "unknown_heartbeat" });
  }
  const db = env.WATCHDOG_DB;
  if (!db) {
    return jsonResp(503, { error: "db_unavailable" });
  }

  const nowMs = Date.now();
  const nowSec = Math.floor(nowMs / 1000);
  const hourBucket = Math.floor(nowSec / 3600);
  const source = `${environment}:${name}`;
  const isLiveness = body?.liveness === true;
  const isV2 = Number(body?.schema) === 2;
  const incomingOk = isV2 ? (typeof body.ok === "boolean" ? body.ok : null) : null;
  const incomingServiceOk = typeof body?.service_ok === "boolean" ? body.service_ok : incomingOk;
  const incomingRoutes = isV2 ? normalizeRoutes(body.failing_public_routes) : null;
  const detail = String(body?.detail || "").slice(0, 300);
  const rawDelivery = body?.last_delivery_ok_at;
  const intervalSec = hbIntervalSec(hbDef);
  const missLimit = hbMissLimit(hbDef);
  const maxAgeSec = hbMaxAgeSec(hbDef);
  const bucketExpected = intervalSec <= 3600 ? Math.max(1, Math.floor(3600 / intervalSec)) : 1;

  try {
    await initSchema(db, nowSec);
    const prevRow = await db
      .prepare("SELECT * FROM heartbeats WHERE source = ?")
      .bind(source)
      .first();
    const prev = rowToHbObj(prevRow);
    const lastDelivery =
      rawDelivery !== null && rawDelivery !== undefined && Number.isFinite(Number(rawDelivery))
        ? Math.floor(Number(rawDelivery))
        : prev?.last_delivery_ok_at ?? null;
    const summary =
      body?.summary && typeof body.summary === "object" ? body.summary : prev?.summary ?? null;
    const schemaVer = isLiveness ? Number(prev?.schema || 1) : isV2 ? 2 : 1;
    const effectiveOk = isLiveness ? prev?.ok ?? null : incomingOk;
    const lastOkInt = effectiveOk === true ? 1 : effectiveOk === false ? 0 : null;
    const routesArr = isLiveness ? prev?.failing_public_routes || [] : incomingRoutes || [];
    const storedDetail = isLiveness ? String(prev?.detail || "").slice(0, 300) : detail;
    const healthyInc = !isLiveness && isV2 && incomingServiceOk === true ? 1 : 0;

    await db.batch([
      db
        .prepare(
          "INSERT INTO heartbeats (" +
            "source, environment, name, schema_ver, interval_sec, miss_limit, max_age_sec, " +
            "last_seen_sec, last_ok, last_delivery_ok_at, detail, routes_json, summary_json" +
            ") VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) " +
            "ON CONFLICT(source) DO UPDATE SET " +
            "schema_ver = excluded.schema_ver, " +
            "interval_sec = excluded.interval_sec, " +
            "miss_limit = excluded.miss_limit, " +
            "max_age_sec = excluded.max_age_sec, " +
            "last_seen_sec = excluded.last_seen_sec, " +
            "last_ok = excluded.last_ok, " +
            "last_delivery_ok_at = excluded.last_delivery_ok_at, " +
            "detail = excluded.detail, " +
            "routes_json = excluded.routes_json, " +
            "summary_json = excluded.summary_json",
        )
        .bind(
          source,
          environment,
          name,
          schemaVer,
          intervalSec,
          missLimit,
          maxAgeSec,
          nowSec,
          lastOkInt,
          lastDelivery,
          storedDetail,
          JSON.stringify(routesArr),
          summary ? JSON.stringify(summary) : null,
        ),
      db
        .prepare(
          "INSERT INTO sla_hourly (source, hour_bucket, expected, received, healthy) " +
            "VALUES (?, ?, ?, 1, ?) " +
            "ON CONFLICT(source, hour_bucket) DO UPDATE SET " +
            "expected = MAX(sla_hourly.expected, excluded.expected), " +
            "received = MIN(sla_hourly.received + 1, MAX(sla_hourly.expected, excluded.expected)), " +
            "healthy = MIN(" +
            "sla_hourly.healthy + excluded.healthy, " +
            "MIN(sla_hourly.received + 1, MAX(sla_hourly.expected, excluded.expected)))",
        )
        .bind(source, hourBucket, bucketExpected, healthyInc),
    ]);

    // Only an explicit v2 ok=true verdict clears active stale/unhealthy alerts (#159).
    if (!isLiveness && isV2 && incomingOk === true) {
      await maybeUpdateReportSchedule(db, environment, name, body, detail, nowSec);
      const { row, meta } = await readCronMeta(db);
      if (meta.active_alerts && typeof meta.active_alerts === "object") {
        const nextAlerts = { ...meta.active_alerts };
        let changed = false;
        for (const key of [`${source}:heartbeat-stale`, `${source}:heartbeat-unhealthy`]) {
          if (key in nextAlerts) {
            delete nextAlerts[key];
            changed = true;
          }
        }
        if (changed) {
          await writeCronMeta(db, Number(row?.last_sent_sec || 0), {
            ...meta,
            active_alerts: nextAlerts,
          });
        }
      }
    }
    return jsonResp(200, { ok: true, stored: true });
  } catch (err) {
    console.error(
      JSON.stringify({ event: "watchdog.heartbeat.error", source, err: String(err).slice(0, 120) }),
    );
    return jsonResp(200, { ok: false, stored: false, reason: "db_write_failed" });
  }
}

async function buildStatusPayload(env) {
  const nowMs = Date.now();
  const nowSec = Math.floor(nowMs / 1000);
  const nowBucket = Math.floor(nowSec / 3600);
  const maxAgeSec = Number(env.WATCHDOG_STATUS_MAX_AGE_SECONDS || 1200);
  const ready = await hasSchema(env.WATCHDOG_DB);
  let meta = {};
  const heartbeats = {};
  let slaRollups = {};
  let schedules = {};
  let anyHbUnknown = false;
  let anyHbFault = false;
  if (ready) {
    try {
      const hbDefs = parseHeartbeats(env);
      meta = (await readCronMeta(env.WATCHDOG_DB)).meta;
      for (const h of hbDefs) {
        const key = `${h.environment}:${h.name}`;
        const row = await env.WATCHDOG_DB.prepare("SELECT * FROM heartbeats WHERE source = ?")
          .bind(key)
          .first();
        const rec = rowToHbObj(row);
        const maxAge = hbMaxAgeSec(h);
        const hbAge = rec?.ts_ms ? Math.round((nowMs - rec.ts_ms) / 1000) : null;
        const triState =
          !rec || hbAge === null || hbAge > maxAge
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
        heartbeats[key] = rec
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
      slaRollups = await readSlaRollups(env.WATCHDOG_DB, hbDefs, nowBucket);
      schedules = await readSchedulesSummary(env.WATCHDOG_DB, nowSec);
    } catch {
      meta = {};
      slaRollups = {};
      schedules = {};
    }
  }
  const runTs = Number(meta.last_run_ms || 0);
  const ageSec = runTs ? Math.round((nowMs - runTs) / 1000) : null;
  const deliveryFailed = meta.delivery_ok === false;
  const emailHbFailed = meta.email_hb_ok === false;
  const staleOrNeverRun = !runTs || ageSec === null || ageSec > maxAgeSec;
  const ok = !staleOrNeverRun && !deliveryFailed && !emailHbFailed;
  const activeAlertsObj =
    meta.active_alerts && typeof meta.active_alerts === "object" ? meta.active_alerts : {};
  const overallTriState =
    deliveryFailed || emailHbFailed || anyHbFault || Object.keys(activeAlertsObj).length > 0
      ? "FAULT"
      : staleOrNeverRun || anyHbUnknown
        ? "UNKNOWN"
        : "OK";
  const outages = Array.isArray(meta.outages) ? meta.outages : [];
  return {
    ok,
    tri_state: overallTriState,
    last_run_ms: runTs || null,
    age_sec: ageSec,
    active_alerts: activeAlertsObj,
    suppressed: Array.isArray(meta.suppressed) ? meta.suppressed : [],
    open_outages: outages.filter((o) => o.end === null).slice(-10),
    heartbeats,
    sla_rollups: slaRollups,
    schedules,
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
  if (reqType === "email_heartbeat") {
    if (!env.WATCHDOG_DB) {
      return jsonResp(503, {
        type: "email_heartbeat",
        ok: false,
        delivery_ok: false,
        channels: [],
        error: "db_unavailable",
      });
    }
    if (!(env.RESEND_API_KEY && env.ALERT_EMAIL_TO && env.ALERT_EMAIL_FROM)) {
      return jsonResp(503, {
        type: "email_heartbeat",
        ok: false,
        delivery_ok: false,
        channels: [],
        error: "email_channel_unconfigured",
      });
    }
    const nowMs = Date.now();
    const nowSec = Math.floor(nowMs / 1000);
    const dayKey = new Date(nowMs).toISOString().slice(0, 10);
    await initSchema(env.WATCHDOG_DB, nowSec);
    const { row, meta } = await readCronMeta(env.WATCHDOG_DB);
    const nextMeta = { ...meta };
    const errObj = await runWeeklyEmailHeartbeat(
      env,
      env.WATCHDOG_DB,
      nowSec,
      dayKey,
      nextMeta,
      true,
    );
    if (!errObj?.status_code) {
      await writeCronMeta(env.WATCHDOG_DB, Number(row?.last_sent_sec || 0), nextMeta);
    }
    if (!errObj) {
      return jsonResp(200, {
        type: "email_heartbeat",
        ok: true,
        delivery_ok: true,
        channels: ["resend"],
      });
    }
    return jsonResp(errObj.status_code || 502, {
      type: "email_heartbeat",
      ok: false,
      delivery_ok: false,
      channels: [],
      error: errObj.error,
    });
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
  let outages = [];
  if (await hasSchema(env.WATCHDOG_DB)) {
    try {
      const { meta } = await readCronMeta(env.WATCHDOG_DB);
      outages = Array.isArray(meta.outages) ? meta.outages : [];
    } catch {
      outages = [];
    }
  }
  return jsonResp(200, { outages });
}

// Read-only D1 export for off-platform archival. Strictly requires dedicated WATCHDOG_AUTH_TOKEN
// with zero fallback to WATCHDOG_STATUS_TOKEN and performs zero D1 writes.
async function handleSlaExport(request, env, url) {
  if (!requireBearer(request, env.WATCHDOG_AUTH_TOKEN)) {
    return jsonResp(401, { error: "unauthorized" });
  }
  if (!env.WATCHDOG_DB) {
    return jsonResp(503, { error: "db_unavailable" });
  }
  const nowSec = Math.floor(Date.now() / 1000);
  const ready = await hasSchema(env.WATCHDOG_DB);
  if (!ready) {
    return jsonResp(503, { error: "schema_unavailable" });
  }
  let slaRows = [];
  let scheduleRows = [];
  try {
    const [slaRes, schedRes] = await Promise.all([
      env.WATCHDOG_DB.prepare(
        "SELECT source, hour_bucket, expected, received, healthy " +
          "FROM sla_hourly ORDER BY source, hour_bucket",
      ).all(),
      env.WATCHDOG_DB.prepare(
        "SELECT name, period_sec, last_sent_sec, meta_json " +
          "FROM schedules ORDER BY name",
      ).all(),
    ]);
    slaRows = Array.isArray(slaRes?.results) ? slaRes.results : [];
    scheduleRows = Array.isArray(schedRes?.results) ? schedRes.results : [];
  } catch {
    return jsonResp(503, { error: "db_read_failed" });
  }
  const payload = JSON.stringify({
    schema_version: 1,
    exported_at_sec: nowSec,
    schema_ready: ready,
    sla_hourly: slaRows,
    schedules: scheduleRows,
  });
  const fmt = (url.searchParams.get("format") || "").trim().toLowerCase();
  if (fmt === "json") {
    return new Response(payload, {
      status: 200,
      headers: {
        "content-type": "application/json",
        "cache-control": "no-store",
      },
    });
  }
  const gzStream = new Response(payload).body.pipeThrough(new CompressionStream("gzip"));
  const gzBuf = await new Response(gzStream).arrayBuffer();
  return new Response(gzBuf, {
    status: 200,
    headers: {
      "content-type": "application/gzip",
      "content-length": String(gzBuf.byteLength),
      "cache-control": "no-store",
    },
  });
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

async function runWeeklyEmailHeartbeat(env, db, nowSec, dayKey, meta, force = false) {
  if (!(env.RESEND_API_KEY && env.ALERT_EMAIL_TO && env.ALERT_EMAIL_FROM)) {
    if (!force) return null;
    return {
      id: "production:watchdog:email-heartbeat",
      url: "resend:weekly_email_heartbeat",
      error: "email_channel_unconfigured",
      severity: "P1",
      status_code: 503,
    };
  }
  const emailRow = await db
    .prepare("SELECT period_sec, last_sent_sec FROM schedules WHERE name = ?")
    .bind("weekly_email_heartbeat")
    .first();
  const periodSec = Number(emailRow?.period_sec || EMAIL_HEARTBEAT_PERIOD_SEC);
  const lastSentSec = Number(emailRow?.last_sent_sec || 0);
  if (!force && nowSec - lastSentSec < periodSec) {
    return null;
  }
  if (meta.email_day !== dayKey) {
    meta.email_day = dayKey;
    meta.emails_today = 0;
  }
  if (Number(meta.emails_today || 0) >= EMAIL_DAILY_SEND_CAP) {
    if (!force) return null;
    return {
      id: "production:watchdog:email-heartbeat",
      url: "resend:weekly_email_heartbeat",
      error: "email_daily_cap_reached",
      severity: "P1",
      status_code: 429,
    };
  }
  meta.emails_today = Number(meta.emails_today || 0) + 1;
  try {
    const resp = await fetch("https://api.resend.com/emails", {
      method: "POST",
      headers: {
        "content-type": "application/json",
        Authorization: `Bearer ${env.RESEND_API_KEY}`,
      },
      body: JSON.stringify({
        from: env.ALERT_EMAIL_FROM,
        to: [env.ALERT_EMAIL_TO],
        subject: "[infra3] Weekly Watchdog Email Heartbeat (OK)",
        text: "Out-of-band Watchdog weekly email liveness heartbeat.",
      }),
    });
    if (!resp.ok) {
      throw new Error(`resend_http_${resp.status}`);
    }
    meta.email_hb_ok = true;
    delete meta.email_hb_err;
    await db
      .prepare("UPDATE schedules SET last_sent_sec = ? WHERE name = 'weekly_email_heartbeat'")
      .bind(nowSec)
      .run();
    return null;
  } catch (err) {
    const msg = String(err).slice(0, 120);
    meta.email_hb_ok = false;
    meta.email_hb_err = msg;
    return {
      id: "production:watchdog:email-heartbeat",
      url: "resend:weekly_email_heartbeat",
      error: `email_heartbeat_failed(${msg})`,
      severity: "P1",
    };
  }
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
  const nowSec = Math.floor(nowMs / 1000);
  const hourBucket = Math.floor(nowSec / 3600);
  const dayKey = new Date(nowMs).toISOString().slice(0, 10);
  const allTargets = parseTargets(env);
  const targets = opts.targetFilter
    ? allTargets.filter((t) => t.name === opts.targetFilter || t.url === opts.targetFilter)
    : allTargets;
  if (opts.targetFilter && targets.length === 0) {
    return { notFound: true, checked: 0, failures: [], suppressed: [], notified: 0 };
  }

  const hbDefs = parseHeartbeats(env);
  const db = env.WATCHDOG_DB;
  let dbReady = false;
  let cronMeta = {};
  const hbRecords = {};

  if (db) {
    try {
      if (sendCronAlerts) {
        await initSchema(db, nowSec);
        dbReady = true;
      } else {
        dbReady = await hasSchema(db);
      }
      if (dbReady) {
        if (evalHeartbeats) {
          cronMeta = { ...(await readCronMeta(db)).meta };
        }
        for (const h of hbDefs) {
          const key = `${h.environment}:${h.name}`;
          const row = await db
            .prepare("SELECT * FROM heartbeats WHERE source = ?")
            .bind(key)
            .first();
          hbRecords[key] = rowToHbObj(row);
        }
      }
    } catch {
      dbReady = false;
      cronMeta = {};
    }
  }

  const prodHb = hbRecords["production:platform-alerting-probes"] || null;
  const prodHbDef = hbDefs.find(
    (h) => h.environment === "production" && h.name === "platform-alerting-probes",
  );
  const prodHbMaxAgeSec = hbMaxAgeSec(prodHbDef);
  const streaks = { ...(cronMeta.streaks || {}) };
  const lastHealthy = { ...(cronMeta.last_healthy || {}) };
  const currentFailures = [];
  const suppressed = [];
  let suppressedProdOutage = false;

  for (const t of targets) {
    const headers = accessHeaders(env, t);
    let failure = await probe(t, headers);
    if (failure) {
      const retryMs = Number(env.WATCHDOG_RETRY_MS ?? (hbDefs.length > 0 ? 0 : 5000));
      if (retryMs > 0) {
        await new Promise((done) => setTimeout(done, retryMs));
        failure = await probe(t, headers);
      }
    }
    if (failure) {
      if (isSuppressedByHeartbeat(t, prodHb, nowMs, lastHealthy[t.url], prodHbMaxAgeSec)) {
        suppressed.push(t.name);
        if (t.environment === "production" && (t.severity || "P0") !== "P2") {
          suppressedProdOutage = true;
        }
        continue;
      }
      currentFailures.push({
        ...failure,
        id: `${t.environment}:${t.name}:entrypoint`,
        severity: failure.severity || t.severity,
      });
    } else {
      lastHealthy[t.url] = nowMs;
    }
  }

  const hasBootstrapAnchor = dbReady && Number.isFinite(Number(cronMeta.bootstrapped_sec));
  const bootstrappedSec = hasBootstrapAnchor ? Number(cronMeta.bootstrapped_sec) : 0;
  const hbFailures = [];
  if (evalHeartbeats && hbDefs.length > 0) {
    for (const h of hbDefs) {
      if (h.environment !== "production") continue;
      const key = `${h.environment}:${h.name}`;
      const rec = hbRecords[key];
      const maxAgeSec = hbMaxAgeSec(h);
      const staleId = `${key}:heartbeat-stale`;
      const badId = `${key}:heartbeat-unhealthy`;
      const inColdStartGrace =
        sendCronAlerts &&
        !opts.isManual &&
        hasBootstrapAnchor &&
        nowSec - bootstrappedSec <= maxAgeSec;
      if (!rec || !rec.last_seen_sec || nowSec - Number(rec.last_seen_sec) > maxAgeSec) {
        if (!inColdStartGrace) {
          const ageTxt = rec?.last_seen_sec
            ? `${Math.round((nowSec - Number(rec.last_seen_sec)) / 60)}m`
            : "missing";
          hbFailures.push({
            id: staleId,
            url: key,
            error: `heartbeat_stale(${ageTxt})`,
            severity: h.severity || "P0",
          });
        }
      }
      if (rec && rec.schema === 2 && rec.ok === false && nowSec - Number(rec.last_seen_sec) <= maxAgeSec) {
        const nextStreak = Number(streaks[badId] || 0) + 1;
        if (sendCronAlerts) {
          streaks[badId] = nextStreak;
        }
        const alreadyActive = Boolean((cronMeta.active_alerts || {})[badId]);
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

  const prevEmailHbOk = cronMeta.email_hb_ok;
  const prevEmailsToday = cronMeta.emails_today;
  const prevEmailDay = cronMeta.email_day;
  let emailHbFailure = null;
  if (sendCronAlerts && dbReady) {
    try {
      emailHbFailure = await runWeeklyEmailHeartbeat(env, db, nowSec, dayKey, cronMeta);
    } catch {
      emailHbFailure = null;
    }
  }

  const allCurrent = [
    ...currentFailures,
    ...hbFailures,
    ...(emailHbFailure ? [emailHbFailure] : []),
  ];
  if (!sendCronAlerts) {
    const triState =
      allCurrent.length > 0 || Object.keys(cronMeta.active_alerts || {}).length > 0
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

  const isOutage =
    suppressedProdOutage ||
    allCurrent.some(
      (f) =>
        f.severity !== "P2" &&
        isProduction(f.id) &&
        (f.id === "production:platform-alerting-probes:heartbeat-stale" ||
          !f.id.includes("heartbeat")),
    );
  const prevIds = Array.isArray(cronMeta.failing_ids) ? cronMeta.failing_ids : [];
  const renotifyMs = Number(env.WATCHDOG_RENOTIFY_SECONDS || 21600) * 1000;
  const activeAlerts = { ...(cronMeta.active_alerts || {}) };
  // Any beat after a silence was told ends it, healthy or not, so the next one is new (#442).
  for (const item of hbFailures) {
    const told = activeAlerts[item.id];
    if (!told || !item.id.endsWith(":heartbeat-stale")) continue;
    const seenSec = Number(hbRecords[item.url]?.last_seen_sec || 0);
    if (seenSec >= Math.floor(Number(told.last_sent_ms || 0) / 1000)) delete activeAlerts[item.id];
  }
  const failures = opts.forceNotify
    ? allCurrent
    : allCurrent.filter((item) => {
        const prevAlert = activeAlerts[item.id];
        if (prevAlert) return nowMs - Number(prevAlert.last_sent_ms || 0) >= renotifyMs;
        // One ok beat closes a pipeline alert. If the last check saw the same fault, it is
        // flapping, not new. A silence is never held back this way.
        return !(item.id.endsWith(":heartbeat-unhealthy") && prevIds.includes(item.id));
      });

  const pushed = failures.filter((f) => isProduction(f.id));
  let deliveryOk = true;
  let nextActive = activeAlerts;
  let nextIds = prevIds;
  try {
    await sendAlert(env, pushed, cronMeta, dayKey);
    nextIds = allCurrent.map((item) => item.id);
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
    console.error(
      JSON.stringify({ event: "watchdog.delivery.error", err: String(err).slice(0, 120) }),
    );
  } finally {
    if (dbReady) {
      const nextOutages = updateOutages(cronMeta.outages || [], isOutage, nowMs);
      const nextMeta = {
        ...cronMeta,
        bootstrapped_sec: bootstrappedSec,
        last_run_ms: nowMs,
        delivery_ok: deliveryOk,
        streaks,
        last_healthy: lastHealthy,
        active_alerts: nextActive,
        suppressed,
        failing_ids: nextIds,
        outages: nextOutages,
      };
      const transitioned =
        !deliveryOk ||
        JSON.stringify(nextMeta.active_alerts) !== JSON.stringify(cronMeta.active_alerts || {}) ||
        JSON.stringify(nextMeta.outages) !== JSON.stringify(cronMeta.outages || {}) ||
        JSON.stringify(nextMeta.streaks) !== JSON.stringify(cronMeta.streaks || {}) ||
        JSON.stringify(nextMeta.failing_ids) !== JSON.stringify(prevIds) ||
        nextMeta.email_hb_ok !== prevEmailHbOk ||
        nextMeta.emails_today !== prevEmailsToday ||
        nextMeta.email_day !== prevEmailDay;
      const skipManualNoop =
        opts.isManual &&
        !transitioned &&
        !isOutage &&
        Boolean(cronMeta.last_run_ms) &&
        nowMs - Number(cronMeta.last_run_ms) < MANUAL_COALESCE_MS;
      try {
        if (!skipManualNoop) {
          const stmts = [
            db
              .prepare(
                "INSERT INTO schedules (name, period_sec, last_sent_sec, meta_json) " +
                  "VALUES ('watchdog_cron', ?, ?, ?) " +
                  "ON CONFLICT(name) DO UPDATE SET last_sent_sec = excluded.last_sent_sec, " +
                  "meta_json = excluded.meta_json",
              )
              .bind(CRON_INTERVAL_SEC, nowSec, JSON.stringify(nextMeta)),
          ];
          // Pre-initialize dark-hour SLA rows for sub-hourly/hourly sources so silent hours count.
          for (const h of hbDefs) {
            const iv = hbIntervalSec(h);
            if (iv <= 3600) {
              const exp = Math.max(1, Math.floor(3600 / iv));
              stmts.push(
                db
                  .prepare(
                    "INSERT OR IGNORE INTO sla_hourly " +
                      "(source, hour_bucket, expected, received, healthy) VALUES (?, ?, ?, 0, 0)",
                  )
                  .bind(`${h.environment}:${h.name}`, hourBucket, exp),
              );
            }
          }
          await db.batch(stmts);
        }
      } catch {
        // D1 write failure must not mask the alert outcome.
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
  const cutoff = nowMs - OUTAGE_RETENTION_MS;
  const list = Array.isArray(existing)
    ? existing.filter((o) => o && (o.end === null || Number(o.end) >= cutoff))
    : [];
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
  return list;
}

async function sendAlert(env, failures, meta, dayKey) {
  const mode = String(env.ALERT_DELIVERY_MODE || "").trim();
  const hasFeishu = Boolean(env.FEISHU_APP_ID && env.FEISHU_APP_SECRET && env.FEISHU_CHAT_ID);
  let deliveredAny = false;
  if (failures.length > 0 && env.ALERT_WEBHOOK_URL) {
    try {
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
    } catch (whErr) {
      if (hasFeishu) {
        try {
          await sendFeishuAppCard(env, failures);
        } catch (feishuErr) {
          await sendResendFallback(env, failures, feishuErr, meta, dayKey);
        }
      } else {
        await sendResendFallback(env, failures, whErr, meta, dayKey);
      }
      throw whErr;
    }
  }
  if (failures.length > 0 && hasFeishu) {
    try {
      await sendFeishuAppCard(env, failures);
      deliveredAny = true;
    } catch (feishuErr) {
      await sendResendFallback(env, failures, feishuErr, meta, dayKey);
      throw feishuErr;
    }
  }
  if (failures.length > 0 && !deliveredAny) {
    throw new Error(`alert_channel_unconfigured(${mode || "none"})`);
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

async function sendResendFallback(env, failures, feishuErr, meta, dayKey) {
  if (!(env.RESEND_API_KEY && env.ALERT_EMAIL_TO && env.ALERT_EMAIL_FROM)) {
    console.error(JSON.stringify({ event: "watchdog.delivery.escalation_unavailable" }));
    return;
  }
  if (meta && typeof meta === "object") {
    if (meta.email_day !== dayKey) {
      meta.email_day = dayKey;
      meta.emails_today = 0;
    }
    if (Number(meta.emails_today || 0) >= EMAIL_DAILY_SEND_CAP) {
      console.error(JSON.stringify({ event: "watchdog.delivery.email_cap_reached" }));
      return;
    }
    meta.emails_today = Number(meta.emails_today || 0) + 1;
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

async function probe({ url, statuses: expectedStatuses, healthBody }, headers) {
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
    if (!ok) return { url, status: resp.status };
    return healthBody ? bodyFault(url, await resp.text()) : null;
  } catch (err) {
    return { url, error: String(err) };
  }
}

// The health contract of infra2-sdk (docs/contract.md): only `status: "healthy"` is healthy.
function bodyFault(url, text) {
  const body = parseJson(text, null);
  if (body?.status === "healthy") return null;
  if (body?.status !== "degraded") return { url, error: "health_body_unreadable" };
  const listed = Array.isArray(body.verdicts) ? body.verdicts : [];
  const failed = [
    ...Object.entries(body.checks || {}).map(([name, check]) => ({ ...check, name })),
    ...listed.filter((v) => v?.critical),
  ].filter((c) => c.ok !== true);
  const fault = { url, error: `degraded(${failed.map((c) => c.name).join(",").slice(0, 100)})` };
  // Only checks that the app itself calls not critical: told, but no outage.
  const minor = failed.length > 0 && failed.every((c) => c.critical === false);
  return minor ? { ...fault, severity: "P2" } : fault;
}

const REPORT_MODE_TO_SCHEDULE = {
  daily: "daily_report",
  weekly: "weekly_report",
  monthly: "monthly_report",
};

function resolveReportScheduleName(body, detail) {
  const mode = String(body?.report_mode || "")
    .trim()
    .toLowerCase();
  if (Object.hasOwn(REPORT_MODE_TO_SCHEDULE, mode)) {
    return REPORT_MODE_TO_SCHEDULE[mode];
  }
  const det = String(detail || "").trim();
  if (det.startsWith("daily_report_sent")) return "daily_report";
  if (det.startsWith("weekly_report_sent")) return "weekly_report";
  if (det.startsWith("monthly_report_sent")) return "monthly_report";
  return null;
}

async function maybeUpdateReportSchedule(db, environment, name, body, detail, nowSec) {
  if (environment !== "production" || name !== "ops-checks-scheduler") return;
  const scheduleName = resolveReportScheduleName(body, detail);
  if (!scheduleName) return;
  await db
    .prepare("UPDATE schedules SET last_sent_sec = ? WHERE name = ?")
    .bind(nowSec, scheduleName)
    .run();
}

async function readSlaRollups(db, hbDefs, nowBucket) {
  const toInt = (v) => {
    const n = Number(v || 0);
    return Number.isFinite(n) ? Math.trunc(n) : 0;
  };
  const b7 = nowBucket - 168 + 1;
  const b30 = nowBucket - 720 + 1;
  const b365 = nowBucket - 8760 + 1;
  const seen = new Set();
  const out = {};
  for (const h of hbDefs) {
    const key = `${h.environment}:${h.name}`;
    if (seen.has(key)) continue;
    if (hbIntervalSec(h) > 3600 && key !== "production:platform-alerting-probes") continue;
    seen.add(key);
    const row = await db
      .prepare(
        "SELECT " +
          "COALESCE(SUM(CASE WHEN hour_bucket >= ? THEN 1 ELSE 0 END), 0) AS b7, " +
          "COALESCE(SUM(CASE WHEN hour_bucket >= ? THEN expected ELSE 0 END), 0) AS e7, " +
          "COALESCE(SUM(CASE WHEN hour_bucket >= ? THEN received ELSE 0 END), 0) AS r7, " +
          "COALESCE(SUM(CASE WHEN hour_bucket >= ? THEN healthy ELSE 0 END), 0) AS h7, " +
          "COALESCE(SUM(CASE WHEN hour_bucket >= ? THEN 1 ELSE 0 END), 0) AS b30, " +
          "COALESCE(SUM(CASE WHEN hour_bucket >= ? THEN expected ELSE 0 END), 0) AS e30, " +
          "COALESCE(SUM(CASE WHEN hour_bucket >= ? THEN received ELSE 0 END), 0) AS r30, " +
          "COALESCE(SUM(CASE WHEN hour_bucket >= ? THEN healthy ELSE 0 END), 0) AS h30, " +
          "COALESCE(COUNT(*), 0) AS b365, " +
          "COALESCE(SUM(expected), 0) AS e365, " +
          "COALESCE(SUM(received), 0) AS r365, " +
          "COALESCE(SUM(healthy), 0) AS h365 " +
          "FROM sla_hourly WHERE source = ? AND hour_bucket >= ?",
      )
      .bind(b7, b7, b7, b7, b30, b30, b30, b30, key, b365)
      .first();
    out[key] = {
      hours_7d: {
        buckets: toInt(row?.b7),
        expected: toInt(row?.e7),
        received: toInt(row?.r7),
        healthy: toInt(row?.h7),
      },
      hours_30d: {
        buckets: toInt(row?.b30),
        expected: toInt(row?.e30),
        received: toInt(row?.r30),
        healthy: toInt(row?.h30),
      },
      hours_365d: {
        buckets: toInt(row?.b365),
        expected: toInt(row?.e365),
        received: toInt(row?.r365),
        healthy: toInt(row?.h365),
      },
    };
  }
  return out;
}

async function readSchedulesSummary(db, nowSec) {
  const res = await db
    .prepare(
      "SELECT name, period_sec, last_sent_sec FROM schedules " +
        "WHERE name IN ('daily_report','weekly_report','monthly_report','weekly_email_heartbeat')",
    )
    .all();
  const out = {};
  for (const row of res?.results || []) {
    const lastSent = Number(row.last_sent_sec || 0);
    out[row.name] = {
      period_sec: Number(row.period_sec || 0),
      last_sent_sec: lastSent,
      age_sec: lastSent > 0 ? Math.max(0, nowSec - lastSent) : null,
    };
  }
  return out;
}
