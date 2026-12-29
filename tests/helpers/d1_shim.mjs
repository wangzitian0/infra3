import { DatabaseSync } from "node:sqlite";

export function createD1Shim(options = {}) {
  const db = new DatabaseSync(":memory:");
  let writes = 0;
  const onWrite = () => {
    writes += 1;
    if (typeof options.onWrite === "function") options.onWrite(writes);
  };
  const isWriteSql = (sql) => /^\s*(INSERT|UPDATE|DELETE|CREATE|DROP|ALTER|REPLACE)\b/i.test(sql);
  const wrap = (sql, params = []) => ({
    bind(...args) {
      return wrap(sql, args);
    },
    async run() {
      if (isWriteSql(sql)) onWrite();
      const info = db.prepare(sql).run(...params);
      return { success: true, meta: { changes: Number(info.changes || 0) } };
    },
    async first() {
      return db.prepare(sql).get(...params) ?? null;
    },
    async all() {
      return { results: db.prepare(sql).all(...params) };
    },
  });
  const d1 = {
    prepare(sql) {
      return wrap(sql);
    },
    async batch(stmts) {
      const results = [];
      for (const s of stmts) results.push(await s.run());
      return results;
    },
    async exec(sql) {
      if (isWriteSql(sql)) onWrite();
      db.exec(sql);
    },
  };
  return {
    db,
    d1,
    getWrites() {
      return writes;
    },
    resetWrites() {
      writes = 0;
    },
    readCronMeta() {
      const row = db.prepare("SELECT meta_json FROM schedules WHERE name = 'watchdog_cron'").get();
      return row ? JSON.parse(row.meta_json) : {};
    },
  };
}
