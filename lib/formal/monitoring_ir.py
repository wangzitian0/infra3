"""Stage 1 behavioral and declarative extractors for R-022/R-023 monitoring and breakers."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

import yaml

from lib.formal.parsers import extract_hcl_resources, hcl_unquote, load_hcl_file, strict_yaml_load

__all__ = [
    "_run_alert_evaluator",
    "extract_circuit_breaker_facts",
    "extract_homer_and_watchdog_facts",
]

_REQ_HOMER_TAGS = frozenset(
    {"R-002", "R-003", "R-004", "R-012", "R-017", "R-018", "R-021", "R-023"}
)
_GUARD_HOSTS = ("data00", "dokploy00", "prod00", "ubuntu100", "ubuntu102")
_PROD_REQ_METRICS = (
    "disk_pct",
    "oom_count",
    "arp_conflicts",
    "daily_backup_age_hours",
    "unhealthy_containers",
)
_FAULT_ID_TO_CODE = {
    "host:prod00:disk": "DISK_WARN",
    "host:prod00:oom": "CONTAINER_OOM",
    "host:prod00:backup": "DAILY_BACKUP_STALE",
    "host:ubuntu100:backup": "WEEKLY_BACKUP_STALE",
    "host:prod00:arp": "ARP_CONFLICT",
    "host:ubuntu102:breaker": "L4_BREAKER_OPEN",
    "host:prod00:containers": "UNHEALTHY_CONTAINER",
}
_EVAL_CACHE: dict[
    tuple[str, int, int, str, int, int], tuple[int, set[str], bool, list[str]]
] = {}

# Isolated runner prevents evaluated code from mutating the formal engine process.
_RUNNER_HARNESS = """
import json, sys
j = json.load(sys.stdin)
ns = {"__name__": "alert_runner", "__file__": "/nonexistent/services/otlp/alert_runner.py"}
exec(compile(j["source"], "alert_runner.py", "exec"), ns)
fn, ma = ns["evaluate_host_faults"], ns["HOST_STALE_SEC"]
out = [fn(c["s"], j["t"], now_ts=j["now"], expected_hosts=tuple(c["e"]),
          optional_hosts=tuple(c["o"])) for c in j["cases"]]
stale = fn({"prod00": {**j["prod_ok"], "generated_at_unix": j["now"] - ma - 1}},
           j["t"], now_ts=j["now"], expected_hosts=("prod00",), optional_hosts=())
print(json.dumps({"max_age": ma, "results": out, "stale": stale}))
"""

_NODE_WATCHDOG_HARNESS = """
import worker from %WORKER_URL%;
const mkKv = (seed = {}) => {
  const m = new Map(Object.entries(seed));
  return { async get(k) { return m.has(k) ? m.get(k) : null; },
           async put(k, v) { m.set(k, String(v)); },
           async delete(k) { m.delete(k); }, _map: m };
};
let st = 200, wh = 0, fm = 0;
globalThis.fetch = async (url) => {
  const u = String(url);
  if (u === "https://hooks.example.invalid/alert") {
    wh++; return new Response('{"code":0}', { status: 200 });
  }
  if (u.includes("/open-apis/auth/v3/tenant_access_token/internal"))
    return new Response('{"code":0,"tenant_access_token":"t"}', { status: 200 });
  if (u.includes("/open-apis/im/v1/messages")) {
    fm++; return new Response('{"code":0}', { status: 200 });
  }
  return new Response("ok", { status: st });
};
const run = async (env) => {
  const w = []; await worker.scheduled({}, env, { waitUntil: (p) => w.push(p) });
  await Promise.all(w);
};
const now = Date.now();
const hb = (ok) => JSON.stringify({ schema: 2, ok, ts_ms: now,
  failing_public_routes: [], last_delivery_ok_at: now / 1000 });
const fresh = { "hb:production:platform-alerting-probes": hb(true),
                "hb:production:ops-checks-scheduler": hb(true) };
const defs = JSON.stringify([
  { environment: "production", name: "platform-alerting-probes", maxAgeSeconds: 5400 },
  { environment: "production", name: "ops-checks-scheduler", maxAgeSeconds: 93600 },
]);
const base = { WATCHDOG_TARGETS: "https://home.example.invalid/", WATCHDOG_HEARTBEATS_JSON: defs };
const kv1 = mkKv(fresh); st = 200; wh = 0; fm = 0;
await run({ ...base, WATCHDOG_STATE: kv1, ALERT_WEBHOOK_URL: "https://hooks.example.invalid/alert",
  FEISHU_APP_ID: "a", FEISHU_APP_SECRET: "s", FEISHU_CHAT_ID: "c" });
const healthyOk = wh === 0 && fm === 0 &&
  (kv1._map.has("watchdog:state") || kv1._map.has("watchdog:last-run"));
const kv2 = mkKv(fresh); st = 503; wh = 0; fm = 0;
await run({ ...base, WATCHDOG_STATE: kv2, WATCHDOG_RETRY_MS: "0",
  ALERT_WEBHOOK_URL: "https://hooks.example.invalid/alert" });
const webhookFaultOk = wh === 1 && kv2._map.has("outage_since_ms");
const kv3 = mkKv(fresh); st = 503; wh = 0; fm = 0;
await run({ ...base, WATCHDOG_STATE: kv3, WATCHDOG_RETRY_MS: "0",
  FEISHU_APP_ID: "a", FEISHU_APP_SECRET: "s", FEISHU_CHAT_ID: "c" });
const feishuFaultOk = fm === 1 && kv3._map.has("outage_since_ms");
console.log(JSON.stringify({ healthyOk, webhookFaultOk, feishuFaultOk }));
"""


def _run_cmd(
    cmd: list[str], *, timeout: int = 15, check: bool = False, **kw: Any
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(cmd, capture_output=True, text=True, check=check, timeout=timeout, **kw)


def _run_alert_evaluator(
    runner_py: Path, alerts_yaml: Path
) -> tuple[int, set[str], bool, list[str]]:
    """Run alert_runner.evaluate_host_faults in an isolated process (R-022, #117)."""
    try:
        rs, as_ = runner_py.stat(), alerts_yaml.stat()
        key = (
            str(runner_py.resolve()), rs.st_mtime_ns, rs.st_size,
            str(alerts_yaml.resolve()), as_.st_mtime_ns, as_.st_size,
        )
    except OSError as exc:
        return 0, set(), False, [f"alert_runner.py or alerts.yaml missing: {exc!r}"]
    if key in _EVAL_CACHE:
        age, codes, ok, errs = _EVAL_CACHE[key]
        return age, set(codes), ok, list(errs)

    now = 1_000_000
    base = {
        "generated_at_unix": now, "disk_pct": 20, "oom_count": 0,
        "arp_conflicts": 0, "unhealthy_containers": [],
    }
    prod_ok = {
        **base,
        "daily_backup_age_hours": 1,
        "running_containers": ["canary-app-production"],
    }
    u100_ok = {**base, "weekly_backup_age_hours": 1}
    u102_br = {**base, "open_breakers": 1, "retry_errors": 0}
    be = {"e": ["prod00", "ubuntu100"], "o": []}
    cases: list[dict[str, Any]] = [
        {**be, "s": {"prod00": prod_ok, "ubuntu100": u100_ok}},
        {**be, "s": {"prod00": {**prod_ok, "disk_pct": 100}, "ubuntu100": u100_ok}},
        {**be, "s": {"prod00": {**prod_ok, "oom_count": 2}, "ubuntu100": u100_ok}},
        {**be, "s": {"prod00": {**prod_ok, "daily_backup_age_hours": 8760}, "ubuntu100": u100_ok}},
        {**be, "s": {"prod00": prod_ok, "ubuntu100": {**u100_ok, "weekly_backup_age_hours": 8760}}},
        {**be, "s": {"prod00": {**prod_ok, "arp_conflicts": 1}, "ubuntu100": u100_ok}},
        {"e": [], "o": ["ubuntu102"], "s": {"ubuntu102": u102_br}},
        {**be, "s": {"prod00": {**prod_ok, "unhealthy_containers": ["bad"]}, "ubuntu100": u100_ok}},
        {"e": ["prod00"], "o": [], "s": {}},
    ]
    stale_idx = len(cases)
    inc_specs = [("prod00", k) for k in _PROD_REQ_METRICS] + [
        ("ubuntu100", "weekly_backup_age_hours")
    ]
    for h_name, field in inc_specs:
        snap = dict(prod_ok if h_name == "prod00" else u100_ok)
        snap.pop(field)
        cases.append({"e": [h_name], "o": [], "s": {h_name: snap}})

    try:
        raw_cfg = yaml.safe_load(alerts_yaml.read_text(encoding="utf-8")) or {}
        t_keys = (
            "STORAGE_WARN_PCT",
            "DAILY_BACKUP_STALE_ALERT_HOURS",
            "WEEKLY_BACKUP_STALE_ALERT_HOURS",
            "ERROR_PAGE_THRESHOLD",
        )
        thresholds = {k: int(raw_cfg[k]) for k in t_keys}
        job = {
            "source": runner_py.read_text(encoding="utf-8"), "t": thresholds,
            "now": now, "cases": cases, "prod_ok": prod_ok,
        }
        with tempfile.TemporaryDirectory() as empty:
            done = _run_cmd(
                [sys.executable, "-I", "-c", _RUNNER_HARNESS],
                input=json.dumps(job), timeout=20, check=True, cwd=empty,
            )
        reply = json.loads(done.stdout)
        max_age, results, stale_res = reply["max_age"], reply["results"], reply["stale"]
        if len(results) != len(cases) or type(max_age) is not int:
            raise ValueError("incomplete evaluator reply")
    except Exception as exc:
        return 0, set(), False, [f"alert_runner.py does not run: {exc!r}"]

    errs: list[str] = []
    healthy_ok = results[0] == []
    if not healthy_ok:
        errs.append(f"healthy baseline emitted faults: {results[0]}")
    codes: set[str] = set()
    for idx, (fid, code) in enumerate(_FAULT_ID_TO_CODE.items(), start=1):
        if fid in {str(f.get("id")) for f in results[idx]}:
            codes.add(code)
        else:
            errs.append(f"alert_runner raises no {code} ({fid})")
    missing_ok = any(f.get("id") == "host:prod00:stale" for f in results[stale_idx - 1])
    stale_ok = any(f.get("id") == "host:prod00:stale" for f in stale_res)
    if not missing_ok:
        errs.append("missing host snapshot did not emit stale fault")
    if not stale_ok:
        errs.append("stale host snapshot did not emit stale fault")
    incomplete_ok = True
    for off, (h_name, field) in enumerate(inc_specs, start=stale_idx):
        if not any(
            f.get("id") == f"host:{h_name}:incomplete" and f.get("status") == "UNKNOWN"
            for f in results[off]
        ):
            incomplete_ok = False
            errs.append(f"omitting {h_name}.{field} did not return UNKNOWN")

    res = (max_age, codes, healthy_ok and missing_ok and stale_ok and incomplete_ok, errs)
    _EVAL_CACHE[key] = (res[0], set(res[1]), res[2], list(res[3]))
    return res


def _run_watchdog_worker(worker_js: Path) -> tuple[bool, bool, list[str]]:
    """Run Cloudflare Worker worker.js under Node in an isolated directory (R-022)."""
    node_bin = shutil.which("node")
    if node_bin is None:
        return False, False, ["node runtime missing for watchdog behavioral check"]
    script = _NODE_WATCHDOG_HARNESS.replace(
        "%WORKER_URL%", json.dumps(worker_js.resolve().as_uri())
    )
    env = {k: v for k, v in os.environ.items() if k in {"PATH", "HOME", "TMPDIR"}}
    try:
        with tempfile.TemporaryDirectory() as empty:
            done = _run_cmd(
                [node_bin, "--input-type=module", "-e", script],
                timeout=20, check=True, cwd=empty, env=env,
            )
        res = json.loads(done.stdout.strip().splitlines()[-1])
    except Exception as exc:
        return False, False, [f"worker.js behavioral check failed: {exc!r}"]

    errs: list[str] = []
    h_ok = bool(res.get("healthyOk"))
    w_ok = bool(res.get("webhookFaultOk"))
    f_ok = bool(res.get("feishuFaultOk"))
    if not h_ok:
        errs.append("worker.js alerted on healthy state or skipped KV run record")
    if not w_ok:
        errs.append("worker.js failed webhook fault alert or outage tracking")
    if not f_ok:
        errs.append("worker.js failed Feishu fault alert or outage tracking")
    ok = h_ok and w_ok and f_ok
    return ok, ok, errs


def _check_monitoring_deployments(root: Path, errs: list[str]) -> bool:
    """Validate declarative deployment wiring across otlp, 20-platform, 10-base, and CI."""
    ok = True
    otlp_compose = root / "services" / "otlp" / "compose.yaml"
    if not otlp_compose.is_file():
        errs.append("missing services/otlp/compose.yaml")
        ok = False
    else:
        yerrs: list[str] = []
        cdata = strict_yaml_load(
            otlp_compose.read_text(encoding="utf-8"), "otlp/compose.yaml", yerrs
        )
        errs.extend(yerrs)
        ab = (
            (cdata or {}).get("services", {}).get("alert-bridge")
            if isinstance(cdata, dict)
            else {}
        )
        cmd = " ".join(str(x) for x in (ab or {}).get("command") or ())
        rst = str((ab or {}).get("restart") or "")
        vols = (cdata or {}).get("volumes") if isinstance(cdata, dict) else {}
        sec_opts = ((vols or {}).get("secrets") or {}).get("driver_opts")
        if (
            not isinstance(ab, dict)
            or "/app/alert_runner.py" not in cmd
            or rst not in {"always", "unless-stopped"}
            or (sec_opts or {}).get("type") != "tmpfs"
        ):
            errs.append("otlp/compose.yaml alert-bridge missing runner, restart policy, or tmpfs")
            ok = False

    plat_tf = root / "stacks" / "20-platform" / "main.tf"
    if not plat_tf.is_file():
        errs.append("missing stacks/20-platform/main.tf")
        ok = False
    else:
        try:
            if "services/otlp/alert_runner.py" not in json.dumps(load_hcl_file(plat_tf)):
                errs.append("stacks/20-platform/main.tf does not inline alert_runner.py")
                ok = False
        except Exception as exc:
            errs.append(f"stacks/20-platform/main.tf parse error: {exc}")
            ok = False

    wd_tf = root / "stacks" / "10-base" / "watchdog.tf"
    if not wd_tf.is_file():
        errs.append("missing stacks/10-base/watchdog.tf")
        ok = False
    else:
        try:
            wd_types = frozenset({
                "cloudflare_workers_kv_namespace",
                "cloudflare_workers_script",
                "cloudflare_workers_cron_trigger",
            })
            wd_items, wd_dups, wd_err = extract_hcl_resources(wd_tf, wd_types)
            if wd_err or wd_dups:
                errs.append(f"watchdog.tf parse error: {wd_err or wd_dups}")
                ok = False
            wd_res = {(r[0], r[1]): r[2] for r in wd_items}
            kv = wd_res.get(("cloudflare_workers_kv_namespace", "watchdog")) or {}
            sc = wd_res.get(("cloudflare_workers_script", "watchdog")) or {}
            cr = wd_res.get(("cloudflare_workers_cron_trigger", "watchdog")) or {}
            kv_lc = kv.get("lifecycle")
            lcs = kv_lc if isinstance(kv_lc, list) else ([kv_lc] if isinstance(kv_lc, dict) else [])
            if not any(isinstance(b, dict) and b.get("prevent_destroy") is True for b in lcs):
                errs.append("watchdog.tf KV namespace missing prevent_destroy = true")
                ok = False
            binds = {
                str(hcl_unquote(b.get("name")))
                for b in (sc.get("bindings") or ())
                if isinstance(b, dict) and b.get("name")
            }
            if not {"WATCHDOG_STATE", "WATCHDOG_TARGETS", "WATCHDOG_HEARTBEATS_JSON"} <= binds:
                errs.append(f"watchdog.tf Worker missing bindings: {sorted(binds)}")
                ok = False
            crons = [
                str(hcl_unquote(s.get("cron")))
                for s in (cr.get("schedules") or ())
                if isinstance(s, dict) and s.get("cron")
            ]
            if "*/30 * * * *" not in crons:
                errs.append(f"watchdog.tf missing */30 * * * * cron schedule: {crons}")
                ok = False
        except Exception as exc:
            errs.append(f"stacks/10-base/watchdog.tf parse error: {exc}")
            ok = False

    wd_wf = root / ".github" / "workflows" / "watchdog.yml"
    if not wd_wf.is_file():
        errs.append("missing .github/workflows/watchdog.yml")
        ok = False
    else:
        yerrs = []
        wdoc = strict_yaml_load(wd_wf.read_text(encoding="utf-8"), "watchdog.yml", yerrs)
        errs.extend(yerrs)
        on_blk = (wdoc.get("on") or wdoc.get(True)) if isinstance(wdoc, dict) else None
        has_sched = isinstance(on_blk, dict) and bool(on_blk.get("schedule"))
        has_rep = "scripts/watchdog_report.py" in json.dumps(wdoc)
        if not (has_sched and has_rep):
            errs.append("watchdog.yml missing schedule crons or watchdog_report.py")
            ok = False
    return ok


def extract_homer_and_watchdog_facts(root: Path) -> dict[str, Any]:
    """Extract Homer sections, central alert_runner behavior, and Watchdog deployment (R-022)."""
    homer_compose = root / "services" / "homer" / "compose.yaml"
    homer_cfg = root / "services" / "homer" / "config.yml"
    runner_py = root / "services" / "otlp" / "alert_runner.py"
    watchdog_js = root / "services" / "watchdog" / "worker.js"
    if not any(p.is_file() for p in (homer_compose, homer_cfg, runner_py, watchdog_js)):
        return {"present": False}

    errs: list[str] = []
    compose_ok = False
    if not homer_compose.is_file():
        errs.append("missing services/homer/compose.yaml")
    else:
        yerrs: list[str] = []
        cdata = strict_yaml_load(
            homer_compose.read_text(encoding="utf-8"), "homer/compose.yaml", yerrs
        )
        errs.extend(yerrs)
        hsvc = (cdata or {}).get("services", {}).get("homer") if isinstance(cdata, dict) else None
        compose_ok = isinstance(hsvc, dict) and isinstance(hsvc.get("healthcheck"), dict)
        if not compose_ok:
            errs.append("services/homer/compose.yaml missing homer service or healthcheck")

    sections_count, cfg_unknown = 0, False
    if not homer_cfg.is_file():
        errs.append("missing services/homer/config.yml")
    else:
        yerrs = []
        cfg_data = strict_yaml_load(
            homer_cfg.read_text(encoding="utf-8"), "homer/config.yml", yerrs
        )
        errs.extend(yerrs)
        if isinstance(cfg_data, dict):
            svcs = cfg_data.get("services")
            if isinstance(svcs, list) and compose_ok:
                found_tags = {
                    str(it.get("tag") or "")
                    for sec in svcs if isinstance(sec, dict)
                    for it in (sec.get("items") or ()) if isinstance(it, dict)
                }
                missing = sorted(_REQ_HOMER_TAGS - found_tags)
                if missing:
                    errs.append(f"services/homer/config.yml missing law tags: {missing}")
                else:
                    sections_count = len(svcs)
            cfg_unknown = "UNKNOWN" in str(cfg_data.get("subtitle") or "")
        if not cfg_unknown:
            errs.append("services/homer/config.yml subtitle must declare stale UNKNOWN display")

    max_age_sec, found_codes, eval_ok = 0, set(), False
    if not runner_py.is_file():
        errs.append("missing services/otlp/alert_runner.py")
    else:
        max_age_sec, found_codes, eval_ok, eval_errs = _run_alert_evaluator(
            runner_py, homer_cfg.with_name("alerts.yaml")
        )
        errs.extend(eval_errs)

    deploy_ok = _check_monitoring_deployments(root, errs)
    worker_ok, im_fault_only_ok = False, False
    if not watchdog_js.is_file():
        errs.append("missing services/watchdog/worker.js")
    else:
        worker_ok, im_fault_only_ok, wd_errs = _run_watchdog_worker(watchdog_js)
        errs.extend(wd_errs)

    return {
        "present": True,
        "sections_count": sections_count,
        "alert_code_count": len(found_codes),
        "max_age_sec": max_age_sec,
        "stale_renders_unknown": cfg_unknown and eval_ok,
        "oob_watchdog_ok": deploy_ok and worker_ok,
        "im_fault_only_ok": im_fault_only_ok,
        "errors": errs,
    }


def extract_circuit_breaker_facts(root: Path) -> dict[str, Any]:
    """Verify R-023 runtime guards, compose restart policies, and breaker paging behavior."""
    guard_sh = root / "scripts" / "runtime_guards.sh"
    guard_yml = root / "hosts" / "common" / "runtime_guards.yml"
    guardian_py = root / "scripts" / "bot_os_guardian.py"
    runner_py = root / "services" / "otlp" / "alert_runner.py"
    alerts_yaml = root / "services" / "homer" / "alerts.yaml"
    compose_files = (
        sorted((root / "services").glob("*/compose.yaml")) if (root / "services").is_dir() else []
    )
    if not compose_files or not all(
        p.is_file() for p in (guard_sh, guard_yml, guardian_py, runner_py, alerts_yaml)
    ):
        return {"present": False}

    errs: list[str] = []
    guard_txt = guard_yml.read_text(encoding="utf-8")
    playbooks_ok = all(
        (root / "hosts" / h / "playbook.yml").is_file()
        and "../common/runtime_guards.yml"
        in (root / "hosts" / h / "playbook.yml").read_text(encoding="utf-8")
        for h in _GUARD_HOSTS
    )
    if not playbooks_ok:
        errs.append("not all managed hosts import ../common/runtime_guards.yml")

    with tempfile.TemporaryDirectory() as tmp:
        tdir = Path(tmp)
        halt_flag = tdir / "halt.flag"
        r_hi = _run_cmd(
            ["bash", str(guard_sh), "--check-storage", "--mock-pct", "90", "--halt-flag",
             str(halt_flag)]
        )
        created = r_hi.returncode == 0 and halt_flag.is_file()
        r_lo = _run_cmd(
            ["bash", str(guard_sh), "--check-storage", "--mock-pct", "40", "--halt-flag",
             str(halt_flag)]
        )
        storage_halt_ok = (
            created
            and r_lo.returncode == 0
            and not halt_flag.exists()
            and "--check-storage" in guard_txt
            and "OnUnitActiveSec=1min" in guard_txt
            and playbooks_ok
        )
        if not storage_halt_ok:
            errs.append("runtime_guards.sh storage halt toggle or 1min timer wiring failed")

        bad_restart: list[str] = []
        for cf in compose_files:
            yerrs: list[str] = []
            cdoc = strict_yaml_load(cf.read_text(encoding="utf-8"), cf.name, yerrs)
            errs.extend(yerrs)
            svcs = (cdoc or {}).get("services") if isinstance(cdoc, dict) else {}
            for sname, sbody in (svcs or {}).items() if isinstance(svcs, dict) else ():
                if sname.startswith("init-") or sname.endswith("-init") or "migrator" in sname:
                    continue
                rst = str((sbody or {}).get("restart") or "") if isinstance(sbody, dict) else ""
                if rst not in {"always", "unless-stopped"}:
                    bad_restart.append(f"{cf.parent.name}:{sname}={rst!r}")
        neigh = tdir / "neigh.txt"
        neigh.write_text(
            "198.51.100.10 dev eth0 lladdr aa:bb:cc:dd:ee:01 REACHABLE\n"
            "198.51.100.10 dev eth0 lladdr aa:bb:cc:dd:ee:02 STALE\n",
            encoding="utf-8",
        )
        r_arp = _run_cmd(["bash", str(guard_sh), "--check-arp", "--neigh-file", str(neigh)])
        arp_ok = r_arp.returncode == 0 and "ARP_CONFLICTS=1" in r_arp.stdout
        autostart_arp_ok = (
            not bad_restart and arp_ok and "--check-arp" in guard_txt and playbooks_ok
        )
        if bad_restart:
            errs.append(f"non-oneshot services missing restart policy: {bad_restart}")
        if not arp_ok:
            errs.append("runtime_guards.sh failed ARP conflict detection")

        g_state = tdir / "guardian.json"
        for _ in range(3):
            _run_cmd([
                sys.executable, str(guardian_py), "--state-file", str(g_state),
                "record-error", "--task", "t", "--error", "boom",
            ])
        snap_file = tdir / "snap.json"
        r_snap = _run_cmd([
            "bash", str(guard_sh), "--mock-pct", "20", "--no-backup",
            "--guardian-state-file", str(g_state), "--snapshot-out", str(snap_file),
        ])
        snap_ok = (
            r_snap.returncode == 0
            and snap_file.is_file()
            and json.loads(snap_file.read_text(encoding="utf-8")).get("open_breakers") == 1
        )
        _age, codes, _eval_ok, eval_errs = _run_alert_evaluator(runner_py, alerts_yaml)
        errs.extend(eval_errs)
        breaker_paging_ok = snap_ok and "L4_BREAKER_OPEN" in codes
        if not breaker_paging_ok:
            errs.append("bot_os_guardian -> runtime_guards -> alert_runner breaker paging failed")

    return {
        "present": True,
        "storage_halt_ok": storage_halt_ok,
        "autostart_arp_ok": autostart_arp_ok,
        "breaker_paging_ok": breaker_paging_ok,
        "errors": errs,
    }
