#!/usr/bin/env bash
# Pull-based encrypted storage machine setup, daily package, and restore CLI (#361).
set -euo pipefail
umask 077

STALE_HOURS=27 OP_STALE_HOURS=192 MIN_FREE_DEF=5368709120 QUOTA_DEF=4294967296 CHANGED=false CFG="" TD="" CLEAN_TGT=""
PROD_BACKUP_INTERVAL_HOURS=24 PROD_BACKUP_MAX_RUN_HOURS=2 NONPROD_BACKUP_INTERVAL_HOURS=168 NONPROD_BACKUP_MAX_RUN_HOURS=6 AUTO_INTEGRITY_VERIFY_HOURS=24
PG_SQL="SELECT table_name || ':' || (xpath('/row/cnt/text()', query_to_xml(format('SELECT count(*) AS cnt FROM %I.%I', table_schema, table_name), false, true, '')))[1]::text FROM information_schema.tables WHERE table_schema='public' ORDER BY table_name;"
VERIFY_CIDS=()
OV_CID=""

cleanup() {
  local rc=$? cid
  for cid in "${VERIFY_CIDS[@]}"; do docker rm -fv "$cid" >/dev/null 2>&1 || true; done
  [ -z "$TD" ] || rm -rf "$TD"
  [ "$rc" -eq 0 ] || [ -z "$CLEAN_TGT" ] || rm -rf "$CLEAN_TGT"
}
trap cleanup EXIT
die() {
  echo "ERROR: $1" >&2
  exit "${2:-1}"
}
err() {
  echo "$1" >> "$TD/err.txt"
}
write_file() {
  [ -f "$1" ] && [ "$(stat -c '%a' "$1")" = "${2#0}" ] && cmp -s "$3" "$1" && return 0
  install -D -m "$2" "$3" "$1.tmp.$$"
  mv -f "$1.tmp.$$" "$1"
  CHANGED=true
}
apply_rc() {
  "${C[rc_bin]}" "$@" >/dev/null
  CHANGED=true
}
load_cfg() {
  [ -f "$CFG" ] || die "config missing: $CFG" 2
  jq -e 'type == "object"' "$CFG" >/dev/null || die "config must be a JSON object" 2
  jq -e '(has("state_s3_access_key") or has("state_s3_secret_key")) | not' "$CFG" >/dev/null || die "state_s3_access_key and state_s3_secret_key are now state_s3_keys: {bucket: {access_key, secret_key}}" 2
  if grep -q 'AGE-SECRET-KEY-' "$CFG" || env | grep -qE '^(AGE_SECRET_KEY|AGE_IDENTITY)=|AGE-SECRET-KEY-'; then
    die "forbidden age private key in config or environment" 2
  fi
  while IFS= read -r -d '' k && IFS= read -r -d '' v; do
    C["$k"]="$v"
  done < <(jq -j --argjson q "$QUOTA_DEF" --argjson mf "$MIN_FREE_DEF" --argjson sh "$STALE_HOURS" '({rustfs_version:"1.1.0",data_dir:"/srv/storage",lock_days:3,rustfs_port:9000,quota_bytes:$q,min_free_bytes:$mf,stale_hours:$sh,bind_host:"127.0.0.1",install_path:"/usr/local/bin/rustfs",rc_bin:"/usr/local/bin/rc",script_install_path:"/usr/local/sbin/storage_backup.sh",env_file:"/etc/infra3/rustfs-storage.env",job_config_path:"/etc/infra3/storage-backup.json",policy_dir:"/etc/infra3/storage-policies",unit_dir:"/etc/systemd/system",state_file:"/var/lib/infra3/storage-backup-state.json",enable_systemd:true,environment:"production",heartbeat_name:"storage-backup"} + .) | to_entries[] | select(.value != null and (.value|type) != "object" and (.value|type) != "array") | .key, "\u0000", (.value|tostring), "\u0000"' "$CFG")
}
rclone_put() {
  if [ ! -s "$1" ] || ! rclone copyto --immutable "$1" "$2" >/dev/null 2>&1 || [ "$(rclone lsjson --files-only "$2" 2>/dev/null | jq -r '.[0].Size // -1' || echo -1)" != "$(stat -c '%s' "$1")" ]; then
    err "upload_failed:$2"
    return 1
  fi
}
safe_untar() {
  tar --numeric-owner -tvf "$1" | awk '{ kind = substr($1,1,1); sub(/^[^ ]+ +[^ ]+ +[^ ]+ +[^ ]+ +[^ ]+ /, "") } kind !~ /^[-d]/ || /^\// || /(^|\/)\.\.(\/|$)/ { exit 1 }' || die "unsafe tar member"
  mkdir -p "$2"
  tar -xf "$1" -C "$2" --no-same-owner
}

cmd_setup() {
  [ "$#*${1:-}" = "2*--config" ] || die "usage: setup --config <file>" 2
  CFG="$2"
  declare -A C=()
  load_cfg
  jq -e '((.rustfs_version // "1.1.0") == "1.1.0") and (((.rustfs_sha256 // "")|ascii_downcase)|(. == "" or test("^[0-9a-f]{64}$"))) and (((.rc_sha256 // "")|ascii_downcase)|(. == "" or test("^[0-9a-f]{64}$"))) and ((.lock_days // 3) >= 3) and ((.quota_bytes // 1) > 0) and ((.bind_host // "127.0.0.1") as $h | $h == "127.0.0.1" or $h == "::1") and (((.data_dir // "/srv/storage")|ascii_downcase)|contains("docker")|not)' "$CFG" >/dev/null || die "invalid setup config" 2
  local ddir="${C[data_dir]}" bkt="${C[local_bucket]}" days="${C[lock_days]}" quota="${C[quota_bytes]}" host="${C[bind_host]}" port="${C[rustfs_port]}" pdir="${C[policy_dir]}" udir="${C[unit_dir]}"
  local cg=$'MemoryHigh=384M\nMemoryMax=512M\nMemorySwapMax=0\nOOMScoreAdjust=500' u_chg=0 pair un src pin dst cout spec role ak sk pn ui
  TD="$(mktemp -d)"
  printf '[Unit]\nDescription=RustFS hot backup store\n[Service]\nEnvironmentFile=%s\nExecStart=%s --address %s:%s %s\n%s\nCPUWeight=25\nIOWeight=25\nNice=10\nRestart=on-failure\n[Install]\nWantedBy=multi-user.target\n' "${C[env_file]}" "${C[install_path]}" "$host" "$port" "$ddir" "$cg" > "$TD/rustfs-storage.service"
  printf '[Unit]\nDescription=Infra3 daily backup package\n[Service]\nType=oneshot\nExecStart=/bin/bash %s daily-run --config %s\n%s\nCPUWeight=20\nIOWeight=20\nNice=15\nIOSchedulingClass=idle\nTimeoutStartSec=%sh\n' "${C[script_install_path]}" "${C[job_config_path]}" "$cg" "$PROD_BACKUP_MAX_RUN_HOURS" > "$TD/infra3-storage-backup.service"
  printf '[Unit]\nDescription=Daily backup\n[Timer]\nOnCalendar=daily\nPersistent=true\n[Install]\nWantedBy=timers.target\n' > "$TD/infra3-storage-backup.timer"
  for pair in "${C[rustfs_binary_src]:-}:${C[rustfs_sha256]:-}:${C[install_path]}" "${C[rc_binary_src]:-}:${C[rc_sha256]:-}:${C[rc_bin]}"; do
    IFS=: read -r src pin dst <<<"$pair"
    [ -n "$src" ] || continue
    echo "${pin,,}  $src" | sha256sum -c --status - || die "sha256 mismatch: $src"
    write_file "$dst" 0700 "$src"
  done
  write_file "${C[script_install_path]}" 0700 "$0"
  printf 'RUSTFS_ACCESS_KEY=%s\nRUSTFS_SECRET_KEY=%s\nRUSTFS_CONSOLE_ENABLE=false\n' "${C[root_access_key]}" "${C[root_secret_key]}" > "$TD/rustfs.env"
  cmp -s "$TD/rustfs.env" "${C[env_file]}" || u_chg=1
  write_file "${C[env_file]}" 0600 "$TD/rustfs.env"
  jq -S 'del(.root_access_key, .root_secret_key, .operator_secret_key)' "$CFG" > "$TD/job.json"
  write_file "${C[job_config_path]}" 0600 "$TD/job.json"
  for un in rustfs-storage.service infra3-storage-backup.service infra3-storage-backup.timer; do
    cmp -s "$TD/$un" "$udir/$un" 2>/dev/null || u_chg=1
    write_file "$udir/$un" 0644 "$TD/$un"
  done
  if [ "${C[enable_systemd]}" = "true" ]; then
    [ "$u_chg" -eq 0 ] || { systemctl daemon-reload; systemctl try-restart rustfs-storage.service; }
    for un in rustfs-storage.service infra3-storage-backup.timer; do
      if ! systemctl is-enabled --quiet "$un" || { [ "$un" = "rustfs-storage.service" ] && ! systemctl is-active --quiet "$un"; }; then
        systemctl enable --now "$un"
        CHANGED=true
      fi
    done
  fi
  curl -fsS --retry 30 --retry-delay 1 --retry-all-errors --max-time 2 "http://$host:$port/health/ready" >/dev/null || die "rustfs not ready"
  for role in bucket writer operator; do
    jq -n --arg role "$role" --arg b "$bkt" '["arn:aws:s3:::\($b)","arn:aws:s3:::\($b)/*"] as $r | {Version:"2012-10-17",Statement:(if $role=="bucket" then [{Effect:"Deny",Principal:{AWS:["*"]},Action:["s3:DeleteBucket","s3:ForceDeleteBucket"],Resource:$r}] elif $role=="writer" then [{Effect:"Allow",Action:["s3:PutObject","s3:GetObject","s3:GetObjectVersion","s3:ListBucket"],Resource:$r}] else [{Effect:"Allow",Action:["s3:GetObject","s3:GetObjectVersion","s3:ListBucket","s3:GetBucketObjectLockConfiguration","s3:ListBucketVersions"],Resource:$r},{Effect:"Deny",Action:["s3:DeleteBucket","s3:ForceDeleteBucket"],Resource:$r}] end)}' > "$TD/$role.json"
    write_file "$pdir/$role.json" 0600 "$TD/$role.json"
  done
  mkdir -p "$TD/rc"
  RC_HOST_admin="http://$(jq -rn --arg s "${C[root_access_key]}" '$s|@uri'):$(jq -rn --arg s "${C[root_secret_key]}" '$s|@uri')@$host:$port"
  export RC_CONFIG_DIR="$TD/rc" RC_HOST_admin
  cout="$("${C[rc_bin]}" bucket create "admin/$bkt" --with-versioning --with-lock --ignore-existing --json)"
  jq -e '.data.effective_versioning and .data.effective_object_lock' <<<"$cout" >/dev/null || die "bucket missing versioning or lock"
  ! jq -e '.data.created == true' <<<"$cout" >/dev/null || CHANGED=true
  "${C[rc_bin]}" bucket lock info --json "admin/$bkt" | jq -e --argjson d "$days" '.data.items[0].default_retention == {mode:"compliance",duration:{unit:"days",value:$d}}' >/dev/null || apply_rc bucket lock set --mode compliance --days "$days" "admin/$bkt"
  "${C[rc_bin]}" bucket quota info --json "admin/$bkt" | jq -e --argjson q "$quota" '.quota == $q' >/dev/null || apply_rc bucket quota set "admin/$bkt" "$quota"
  "${C[rc_bin]}" bucket anonymous get-json "admin/$bkt" | jq -e --slurpfile w "$pdir/bucket.json" '.Statement == $w[0].Statement' >/dev/null || apply_rc bucket anonymous set-json "$pdir/bucket.json" "admin/$bkt"
  for spec in $'writer\t'"${C[local_access_key]}"$'\t'"${C[local_secret_key]}" $'operator\t'"${C[operator_access_key]}"$'\t'"${C[operator_secret_key]}"; do
    IFS=$'\t' read -r role ak sk <<<"$spec"
    pn="infra3-$role"
    "${C[rc_bin]}" admin policy info --json admin "$pn" 2>/dev/null | jq -e --slurpfile w "$pdir/$role.json" '.policy.policy.Statement == $w[0].Statement' >/dev/null || apply_rc admin policy create admin "$pn" "$pdir/$role.json"
    ui="$("${C[rc_bin]}" admin user info --json admin "$ak" 2>/dev/null || echo '{}')"
    jq -e --arg a "$ak" '.accessKey == $a' <<<"$ui" >/dev/null || apply_rc admin user add admin "$ak" "$sk"
    jq -e --arg p "$pn" '(.policies // [])|index($p) != null' <<<"$ui" >/dev/null || apply_rc admin policy attach admin "$pn" --user "$ak"
  done
  jq -n --argjson ch "$CHANGED" --arg b "$bkt" --argjson d "$days" --argjson q "$quota" '{ok:true,changed:$ch,bucket:$b,lock_days:$d,quota_bytes:$q}'
}

cmd_store() {
  local mode="$1" day newest
  [ "$#*${2:-}" = "3*--config" ] || die "usage: $mode --config <file>" 2
  CFG="$3"
  declare -A C=()
  load_cfg
  [[ "${C[age_pubkey]:-}" =~ ^age1[0-9a-z]+$ ]] || die "valid age_pubkey required" 2
  local now_raw="${C[now_utc]:-}" sp="${C[state_file]}" lb="${C[local_bucket]}" ob="${C[owner_r2_bucket]}" data_dir="${C[data_dir]}" repo="${C[repo_path]:-}"
  local quota="${C[quota_bytes]}" min_free="${C[min_free_bytes]}" stale_h="${C[stale_hours]}" now_ep ts iso stg st_json='{"sources":{},"packaged":{}}' free_b used_b disk_ref=0 day_b=0 grp_json='[]'
  read -r now_ep ts iso < <(date -u ${now_raw:+-d "$now_raw"} '+%s %Y%m%dT%H%M%SZ %Y-%m-%dT%H:%M:%SZ')
  TD="$(mktemp -d)"
  stg="$TD/stage"
  mkdir -p "$stg/ssh"
  touch "$TD"/{entries.jsonl,src.jsonl,err.txt,tf.txt}
  jq -r '"[LOCAL]\ntype = s3\nprovider = Other\nno_check_bucket = true\nforce_path_style = true\nendpoint = \(.local_endpoint|rtrimstr("/"))\naccess_key_id = \(.local_access_key)\nsecret_access_key = \(.local_secret_key)\n\n[OWNER]\ntype = s3\nprovider = Cloudflare\nno_check_bucket = true\nendpoint = \(.owner_r2_endpoint|rtrimstr("/"))\naccess_key_id = \(.owner_r2_access_key)\nsecret_access_key = \(.owner_r2_secret_key)" + (. as $c | (.state_s3_keys // {}) | to_entries | map("\n\n[STATE-\(.key)]\ntype = s3\nprovider = Cloudflare\nno_check_bucket = true\nendpoint = \($c.state_s3_endpoint|rtrimstr("/"))\naccess_key_id = \(.value.access_key)\nsecret_access_key = \(.value.secret_key)") | join("")) + (if (.drive_root_folder_id // "") != "" and (.drive_token_json // "") != "" then "\n\n[gdrive]\ntype = drive\nscope = drive.file\nroot_folder_id = \(.drive_root_folder_id)" + (if (.drive_client_id // "") != "" then "\nclient_id = \(.drive_client_id)" else "" end) + (if (.drive_client_secret // "") != "" then "\nclient_secret = \(.drive_client_secret)" else "" end) + "\ntoken = \((if (.drive_token_json|type)=="string" then .drive_token_json else (.drive_token_json|tojson) end))" else "" end)' "$CFG" > "$TD/rclone.conf"
  export RCLONE_CONFIG="$TD/rclone.conf"
  if [ "$mode" = export ]; then
    [[ "${SSH_ORIGINAL_COMMAND:-export latest}" =~ ^export\ (latest|[0-9]{4}-[0-9]{2}-[0-9]{2})$ ]] || die "only: export latest|YYYY-MM-DD" 2
    day="${BASH_REMATCH[1]}"
    newest="$(rclone lsjson --files-only "LOCAL:$lb/package/" | jq -r --arg d "${day//-/}" '[.[].Path | select($d == "latest" or startswith("package-" + $d))] | max // ""')"
    [ -n "$newest" ] || die "no package in the hot store for $day"
    rclone cat "LOCAL:$lb/package/$newest"
    return
  fi
  [ ! -f "$sp" ] || st_json="$(cat "$sp")"
  local p_pfx old_obj cut_ep
  cut_ep=$((now_ep - C[lock_days] * 86400))
  while IFS= read -r p_pfx; do
    [ -n "$p_pfx" ] || continue
    while IFS= read -r old_obj; do
      [ -z "$old_obj" ] || rclone deletefile "LOCAL:$lb/$p_pfx/$old_obj" >/dev/null 2>&1 || true
    done < <(rclone lsjson --files-only "LOCAL:$lb/$p_pfx/" 2>/dev/null | jq -r --argjson cut "$cut_ep" 'sort_by([.ModTime,.Path]) | if length > 1 then .[:-1] else [] end | .[] | select(((.ModTime // "") | sub("\\.[0-9]+";"") | sub("\\+00:00$";"Z") | try fromdateiso8601 catch ($cut + 1)) < $cut) | .Path' 2>/dev/null || true)
  done < <(jq -r '[((.sources // [])[].name), "package"][]' "$CFG")
  free_b="$(df -PB1 "$data_dir" "${TMPDIR:-/tmp}" | awk 'NR > 1 && (least == "" || $4 < least) { least = $4 } END { print least }')"
  used_b="$(rclone size --json "LOCAL:$lb" 2>/dev/null | jq -r '.bytes // 0' || echo 0)"
  if ! ((free_b >= min_free && used_b < quota)); then
    disk_ref=1
    err "disk_guard_refused"
  fi
  add_entry() {
    jq -nc --arg n "$1" --arg p "$2" --argjson z "$(stat -c '%s' "$3")" --arg s "$(sha256sum "$3" | awk '{print $1}')" --arg r "$4" --arg fb "${5:-$iso}" --argjson now "$now_ep" --argjson sh "$stale_h" --argjson oh "$OP_STALE_HOURS" --argjson prev "$st_json" '(if $prev.packaged[$n].remote_key == $r and (($prev.packaged[$n].copy_utc // "") != "") then $prev.packaged[$n].copy_utc else $fb end) as $cu | (($cu | sub("\\.[0-9]+";"") | sub("\\+00:00$";"Z") | try fromdateiso8601 catch $now)) as $ce | (((if $now > $ce then $now - $ce else 0 end) / 36 | round) / 100) as $ah | ($ah >= (if $n == "1password" then $oh else $sh end)) as $st | {man:{source:$n,path:$p,size:$z,sha256:$s,copy_utc:$cu,age_hours:$ah,stale:$st},pkg:{($n):{sha256:$s,remote_key:$r,copy_utc:$cu}}}' >> "$TD/entries.jsonl"
  }
  local nm skey target out rc_ssh rkey mod sz req_json ol_json g rel summ hb stored_ok
  while IFS=$'\t' read -r nm skey target; do
    [ -n "$nm" ] || continue
    out="$stg/ssh/$nm.tar.age"
    rc_ssh=0
    stored_ok=0
    if [ "$disk_ref" -eq 0 ]; then
      ssh -n -i "$skey" -o BatchMode=yes -- "$target" export > "$out" 2>/dev/null || rc_ssh=$?
      if [ "$rc_ssh" -eq 0 ] && [ "$(head -c 21 "$out" | tr -d '\0')" = "age-encryption.org/v1" ]; then
        if rclone_put "$out" "LOCAL:$lb/$nm/$ts.tar.age"; then
          stored_ok=1
          sz="$(stat -c '%s' "$out")"
          day_b=$((day_b + sz))
          add_entry "$nm" "ssh/$nm.tar.age" "$out" "$nm/$ts.tar.age" "$iso"
          jq -nc --arg n "$nm" --argjson b "$sz" '{($n):{bytes:$b}}' >> "$TD/src.jsonl"
        fi
      else
        jq -r --arg n "$nm" --argjson rc "$rc_ssh" --argjson z "$(stat -c '%s' "$out" 2>/dev/null || echo 0)" 'if $rc != 0 then "ssh_rc_\($rc):\($n)" elif $z > 0 then "source_not_age:\($n)" elif (.sources[$n].bytes // 0) > 0 then "source_dropped_to_zero:\($n)" else "source_empty:\($n)" end' <<<"$st_json" >> "$TD/err.txt"
      fi
    fi
    if [ "$stored_ok" -eq 0 ]; then
      rm -f "$out"
      IFS=$'\t' read -r rkey mod < <(rclone lsjson --files-only "LOCAL:$lb/$nm/" 2>/dev/null | jq -r 'sort_by([.ModTime,.Path])|last|select(.)|[.Path,.ModTime]|@tsv') || true
      if [ -n "${rkey:-}" ] && rclone copyto "LOCAL:$lb/$nm/$rkey" "$out" >/dev/null 2>&1 && [ -s "$out" ]; then
        add_entry "$nm" "ssh/$nm.tar.age" "$out" "$nm/$rkey" "$mod"
      fi
    fi
  done < <(jq -r '(.sources // [])[] | [.name, .ssh_key, (.user + "@" + .host)] | @tsv' "$CFG")
  [ -z "$repo" ] || timeout 120 git -C "$repo" pull -q --ff-only >/dev/null 2>&1 || err "git_pull_failed"
  if [ -n "$repo" ] && [ -d "$repo/stacks" ]; then
    grep -rl --include='*.tf' --exclude='*.example' -E '^[[:space:]]*backend[[:space:]]+"s3"[[:space:]]*\{' "$repo/stacks" 2>/dev/null | sed -e "s|^$repo/|tfstate/|" -e 's|/[^/]*$||' | sort -u > "$TD/tf.txt" || true
  fi
  # One read-only key for each state bucket: a stack whose bucket has none fails its copy below.
  if [ -n "${C[state_s3_endpoint]:-}" ] && [ -n "$repo" ] && [ -d "$repo/stacks" ]; then
    while IFS=$'\t' read -r s_stk s_bkt s_key; do
      if [ -z "$s_stk" ] || [ -z "$s_bkt" ] || [ -z "$s_key" ]; then continue; fi
      if rclone cat "STATE-$s_bkt:$s_bkt/$s_key" > "$TD/cur.tfstate" 2>/dev/null && jq -e '(type=="object") and (has("resources")|not) and (has("version")|not) and (has("outputs")|not) and ((.encrypted_data|type)=="string") and ((.encrypted_data|length)>0) and ((.meta|type)=="object") and ((.meta|length)>0)' "$TD/cur.tfstate" >/dev/null 2>&1; then
        s_h="$(sha256sum "$TD/cur.tfstate" | cut -c1-16)"
        rclone_put "$TD/cur.tfstate" "OWNER:$ob/tfstate/$s_stk/$ts-$s_h.tfstate" || true
      else
        err "state_pull_failed:$s_stk"
      fi
    done < <(python3 -c 'import pathlib,re,sys; r=pathlib.Path(sys.argv[1]); hs=re.compile(r"(\"(\\.|[^\"\\])*\")|(/\*.*?\*/|(?://|#).*?$)",re.S|re.M)
for p in sorted((r/"stacks").rglob("*.tf")):
 if p.name.endswith(".example"): continue
 c=hs.sub(lambda m:m.group(1) or "",p.read_text("utf-8"))
 for m in re.finditer(r"\bbackend\s+\"s3\"\s*\{",c):
  d,i=1,m.end()
  while i<len(c) and d>0: d+=(c[i]=="{")-(c[i]=="}"); i+=1
  b=c[m.end():i-1]; bm,km=re.search(r"\bbucket\s*=\s*\"([^\"]+)\"",b),re.search(r"\bkey\s*=\s*\"([^\"]+)\"",b)
  print(p.parent.relative_to(r).as_posix(), bm.group(1) if bm else "", km.group(1) if km else "", sep="\t")' "$repo")
  fi
  if [ -n "${C[watchdog_url]:-}" ] && [ -n "${C[watchdog_auth_token]:-}" ]; then
    if curl -fsS --max-time 30 -H "Authorization: Bearer ${C[watchdog_auth_token]}" -H "Accept: application/gzip" "${C[watchdog_url]%/}/sla-export" -o "$TD/sla.json.gz" 2>/dev/null && python3 -c 'import gzip,json,math,sys; d=json.loads(gzip.decompress(open(sys.argv[1],"rb").read()).decode()); assert d.get("schema_ready") is not False and isinstance(d.get("sla_hourly"),list) and isinstance(d.get("schedules"),list)
def q(v):
 if v is None or isinstance(v,(bool,int)): return "NULL" if v is None else str(int(v))
 if isinstance(v,float): assert math.isfinite(v); return repr(v)
 t=json.dumps(v,separators=(",",":")) if isinstance(v,(dict,list)) else str(v); assert "\x00" not in t; return "\x27"+t.replace("\x27","\x27\x27")+"\x27"
out=["BEGIN TRANSACTION;","CREATE TABLE IF NOT EXISTS sla_hourly (source TEXT NOT NULL, hour_bucket INTEGER NOT NULL, expected INTEGER NOT NULL, received INTEGER NOT NULL, healthy INTEGER NOT NULL, PRIMARY KEY (source, hour_bucket)) WITHOUT ROWID;","CREATE TABLE IF NOT EXISTS schedules (name TEXT PRIMARY KEY, period_sec INTEGER NOT NULL, last_sent_sec INTEGER NOT NULL, meta_json TEXT NOT NULL DEFAULT \x27{}\x27);"]
out+=["INSERT OR REPLACE INTO sla_hourly (source, hour_bucket, expected, received, healthy) VALUES ("+", ".join(q(r[k] if k=="source" else int(r[k])) for k in ("source","hour_bucket","expected","received","healthy"))+");" for r in d["sla_hourly"]]
out+=["INSERT OR REPLACE INTO schedules (name, period_sec, last_sent_sec, meta_json) VALUES ("+q(r["name"])+", "+q(int(r["period_sec"]))+", "+q(int(r["last_sent_sec"]))+", "+q("{}" if r.get("meta_json") is None else r.get("meta_json","{}"))+");" for r in d["schedules"]]
open(sys.argv[2],"wb").write(gzip.compress(("\n".join(out)+"\nCOMMIT;\n").encode(),mtime=0))' "$TD/sla.json.gz" "$TD/sla.sql.gz" 2>/dev/null; then
      rclone_put "$TD/sla.sql.gz" "OWNER:$ob/d1-ledger/$ts-sla.sql.gz" || true
    else
      err "d1_pull_failed"
    fi
  fi
  req_json="$(jq -c --rawfile tf "$TD/tf.txt" '((if ((.required_owner_sources // [])|length) > 0 then .required_owner_sources else ["d1-ledger","openbao"] + ($tf|split("\n")|map(select(length>0))) end) + (if .require_1password == true then ["1password"] else [] end)) | unique' "$CFG")"
  if ol_json="$(rclone lsjson -R --files-only "OWNER:$ob/" 2>/dev/null)"; then
    grp_json="$(jq -c --argjson p "$(jq -c '.owner_prefixes // ["tfstate","d1-ledger","openbao","1password"]' "$CFG")" '[.[]|(.Path|ltrimstr("/")) as $rel|($rel|split("/")) as $ps|select($rel!="" and ($ps|index("keep")|not) and ($p|index($ps[0])!=null))|{g:(if $ps[0]=="tfstate" and ($ps|length)>=3 then ($ps[:-1]|join("/")) else $ps[0] end),mod:(.ModTime // ""),rel:$rel,sz:(.Size // 0)}]|group_by(.g)|map(max_by([.mod,.rel]))' <<<"$ol_json")"
  else
    err "owner_list_failed"
  fi
  while IFS=$'\t' read -r g mod sz rel; do
    [ -n "$g" ] || continue
    if [ "$sz" -le 0 ] || [[ "$rel" == /* || "$rel" == *..* ]]; then
      err "owner_bad_object:$g"
    elif mkdir -p "$(dirname "$stg/owner/$rel")" && rclone copyto "OWNER:$ob/$rel" "$stg/owner/$rel" >/dev/null 2>&1 && [ -s "$stg/owner/$rel" ]; then
      add_entry "$g" "owner/$rel" "$stg/owner/$rel" "$rel" "$mod"
    else
      err "owner_fetch_failed:$g"
    fi
  done < <(jq -r '.[] | [.g, .mod, (.sz|tostring), .rel] | @tsv' <<<"$grp_json")
  jq -r --slurpfile e "$TD/entries.jsonl" --argjson req "$req_json" 'def got(k): $e | map(select(.man.path | startswith(k)) | .man.source); (($req - got("owner/")) + ([(.sources // [])[].name] - got("ssh/")) + (if (.sources // []) == [] then ["no_host_configured"] else [] end) | unique)[] | "missing_source:" + .' "$CFG" >> "$TD/err.txt"
  [ -z "$repo" ] || if mkdir -p "$stg/git-bundle" && git -C "$repo" bundle create "$stg/git-bundle/repo.bundle" --all >/dev/null 2>&1 && [ -s "$stg/git-bundle/repo.bundle" ]; then
    add_entry "git-bundle" "git-bundle/repo.bundle" "$stg/git-bundle/repo.bundle" "bundle/$ts" "$iso"
  else
    err "git_bundle_failed"
  fi
  local pkg_ok=0
  if [ ! -s "$TD/entries.jsonl" ]; then
    err "empty_backup_collected_nothing"
  elif jq -s --arg c "$iso" --rawfile er "$TD/err.txt" '{created_utc:$c,sources:map(.man),missing:($er|split("\n")|map(select(startswith("missing_source:") or startswith("git_") or startswith("owner_"))))}' "$TD/entries.jsonl" > "$stg/package-manifest.json" && tar -cf "$TD/pkg.tar" -C "$stg" . && age -r "${C[age_pubkey]}" -o "$TD/package-$ts.tar.age" "$TD/pkg.tar" >/dev/null 2>&1; then
    pkg_ok=1
    if grep -q '^\[gdrive\]' "$TD/rclone.conf"; then
      rclone_put "$TD/package-$ts.tar.age" "gdrive:keep/package-$ts.tar.age" || pkg_ok=0
    else
      err "missing_drive_config"
      pkg_ok=0
    fi
    rclone_put "$TD/package-$ts.tar.age" "OWNER:$ob/keep/package-$ts.tar.age" || pkg_ok=0
    if [ "$disk_ref" -eq 0 ]; then
      rclone_put "$TD/package-$ts.tar.age" "LOCAL:$lb/package/package-$ts.tar.age" || pkg_ok=0
    else
      pkg_ok=0
    fi
  else
    err "age_enc_fail"
  fi
  if [ "$disk_ref" -eq 0 ] && [ "$pkg_ok" -eq 1 ]; then
    mkdir -p "$(dirname "$sp")"
    jq -nS --argjson prev "$st_json" --slurpfile ns "$TD/src.jsonl" --slurpfile ne "$TD/entries.jsonl" --argjson b "$day_b" --arg u "$iso" '{sources:(($prev.sources // {}) + ($ns|add // {})),packaged:(($prev.packaged // {}) + ($ne|map(.pkg)|add // {})),bytes_per_day:$b,updated_utc:$u}' > "$sp.tmp.$$"
    mv -f "$sp.tmp.$$" "$sp"
  fi
  summ="$(jq -n --argjson b "$day_b" --argjson cap "$((free_b < quota ? free_b : quota))" --argjson p "$(stat -c '%s' "$TD/package-$ts.tar.age" 2>/dev/null || echo 0)" --rawfile er "$TD/err.txt" --slurpfile ne "$TD/entries.jsonl" '($ne|map(.man)) as $m | ((3 * ($b + $p)) > (0.70 * $cap)) as $da | (($m|map(select(.stale)|"stale_source:\(.source):\(.age_hours)h")) + (if $da then ["disk_projection_over_70pct"] else [] end)) as $al | {bytes_per_day:$b,disk_alert:$da,alerts:$al,errors:($er|split("\n")[:-1]),ages:($m|map({key:.source,value:.age_hours})|from_entries)}')"
  if [ -n "${C[watchdog_url]:-}" ] && [ -n "${C[heartbeat_token]:-}" ]; then
    hb="$(jq -n --arg env "${C[environment]}" --arg nm "${C[heartbeat_name]}" --argjson sm "$summ" '{schema:2,environment:$env,name:$nm,ok:((($sm.errors|length)+($sm.alerts|length))==0),detail:((($sm.errors+$sm.alerts)|join(",")) as $d|if $d=="" then "ok" else $d[:300] end),summary:$sm}')"
    curl -fsS --max-time 15 -X POST -H "Content-Type: application/json" -H "Authorization: Bearer ${C[heartbeat_token]}" -d "$hb" "${C[watchdog_url]%/}/heartbeat" >/dev/null 2>&1 || err "heartbeat_unreachable"
  fi
  jq --rawfile er "$TD/err.txt" '($er|split("\n")[:-1]) as $e | {ok:(($e|length)==0)} + . + {errors:$e}' <<<"$summ"
  [ ! -s "$TD/err.txt" ]
}

verify_openbao_snap() {
  local snap="$1" img="$2" key_file="$3" cid="infra3-bao-verify-$$-$RANDOM" tok uk
  [ -s "$key_file" ] || die "openbao unseal key file missing: $key_file" 2
  OV_CID="$cid"
  trap 'docker rm -fv "$OV_CID" >/dev/null 2>&1 || true' EXIT
  docker run -d --network none --name "$cid" "$img" sh -c 'mkdir -p /tmp/raft && printf "storage \"raft\" { path = \"/tmp/raft\"\n node_id = \"v1\" }\nlistener \"tcp\" { address = \"127.0.0.1:8200\"\n cluster_address = \"127.0.0.1:8201\"\n tls_disable = 1 }\napi_addr = \"http://127.0.0.1:8200\"\ncluster_addr = \"http://127.0.0.1:8201\"\n" > /tmp/bao.hcl && exec bao server -config=/tmp/bao.hcl' >/dev/null || die "openbao verify container failed"
  for _ in $(seq 1 30); do docker exec "$cid" wget -qO- http://127.0.0.1:8200/v1/sys/seal-status >/dev/null 2>&1 && break; sleep 1; done
  read -r uk tok < <(docker exec "$cid" env VAULT_ADDR=http://127.0.0.1:8200 bao operator init -key-shares=1 -key-threshold=1 -format=json | jq -er '[.unseal_keys_b64[0], .root_token] | @tsv') || die "openbao scratch init failed"
  jq -nc --arg k "$uk" '{key:$k}' | docker exec -i "$cid" wget -qO- --header='Content-Type: application/json' --post-file=/dev/stdin http://127.0.0.1:8200/v1/sys/unseal | jq -e '.sealed == false' >/dev/null || die "openbao scratch unseal failed"
  docker exec -u 0 -i "$cid" sh -c 'cat > /tmp/bao.snap && chmod 0644 /tmp/bao.snap' < "$snap" || die "openbao snap copy failed"
  docker exec "$cid" env VAULT_ADDR=http://127.0.0.1:8200 VAULT_TOKEN="$tok" bao operator raft snapshot restore -force /tmp/bao.snap >/dev/null || die "openbao raft snapshot restore failed"
  docker restart "$cid" >/dev/null
  for _ in $(seq 1 30); do docker exec "$cid" wget -qO- http://127.0.0.1:8200/v1/sys/seal-status >/dev/null 2>&1 && break; sleep 1; done
  jq -Rrs 'sub("[\r\n]+$"; "") | {key:.}' "$key_file" | docker exec -i "$cid" wget -qO- --header='Content-Type: application/json' --post-file=/dev/stdin http://127.0.0.1:8200/v1/sys/unseal | jq -e '.sealed == false' >/dev/null || die "openbao restored snapshot failed to unseal"
  docker exec "$cid" wget -qO- http://127.0.0.1:8200/v1/sys/seal-status | jq -ec 'select(.sealed == false) | {loaded_into_store:true,sealed:.sealed,storage_type:.storage_type}'
  docker rm -fv "$cid" >/dev/null 2>&1 || true
}

verify_tfstate_decrypt() {
  local fp="$1" rel="$2" key_file="$3" srel="${2#owner/tfstate/}" kjson d="$TD/tfchk"
  srel="${srel%/*}"
  [ -s "$key_file" ] || die "tfstate key file missing: $key_file" 2
  rm -rf "$d"; mkdir -p "$d"; cp "$fp" "$d/s.tfstate"
  printf 'terraform {\n  backend "local" { path = "s.tfstate" }\n}\n' > "$d/main.tf"
  kjson="$(jq -Rs --arg s "$srel" 'sub("[\r\n]+$"; "") + ":state:" + $s' "$key_file")"
  TF_ENCRYPTION="$(printf 'key_provider "pbkdf2" "dedicated_state_key" { passphrase = %s }\nmethod "aes_gcm" "dedicated_state_method" { keys = key_provider.pbkdf2.dedicated_state_key }\nstate { method = method.aes_gcm.dedicated_state_method }\n' "$kjson")"
  TF_ENCRYPTION="$TF_ENCRYPTION" tofu -chdir="$d" init -input=false >/dev/null 2>&1 || true
  TF_ENCRYPTION="$TF_ENCRYPTION" tofu -chdir="$d" state pull 2>/dev/null | jq -ec '{tfstate_encrypted:true,tfstate_decrypted:true,state_version:.version,resource_count:((.resources//[])|length)}' || die "tfstate decrypt failed: $rel"
}

cmd_restore() {
  declare -A O=([date]=latest [pg-user]=postgres [pg-db-prefix]=restored_ [s3-restore-bucket-prefix]=restored-)
  local date_set=0
  while [ "$#" -ge 2 ]; do
    case "$1" in
      --date) O[date]="$2"; date_set=1 ;;
      --package|--ssh-src|--pg-container|--pg-user|--pg-db-prefix|--redis-container|--openbao-verify-image|--openbao-unseal-key-file|--tfstate-key-file|--tfstate-nonprod-key-file|--s3-restore-endpoint|--s3-restore-ak|--s3-restore-sk|--s3-restore-bucket-prefix|--identity|--target-dir|--report) O["${1#--}"]="$2" ;;
      *) die "unknown restore flag: $1" 2 ;;
    esac
    shift 2
  done
  [ "$#" -eq 0 ] || die "unexpected restore arg: $1" 2
  local ident="${O[identity]:-}" tgt="${O[target-dir]:-}" rep="${O[report]:-}" pkg="${O[package]:-}" s3_ep="${O[s3-restore-endpoint]:-}"
  if [ -z "$ident" ] || [ -z "$tgt" ] || [ -z "$rep" ] || [[ ! "${O[date]}" =~ ^(latest|[0-9]{4}-[0-9]{2}-[0-9]{2})$ ]] || { [ -n "$pkg" ] && [ "$date_set" -eq 1 ] && [ "${O[date]}" != "latest" ]; } || { [ -e "$tgt" ] && { [ -L "$tgt" ] || [ ! -d "$tgt" ] || [ -n "$(ls -A "$tgt")" ]; }; }; then
    die "invalid restore flags or non-empty target-dir" 2
  fi
  [ -d "$tgt" ] || CLEAN_TGT="$tgt"
  mkdir -p "$tgt"
  TD="$(mktemp -d)"
  touch "$TD/ver.jsonl"
  if [ -z "$pkg" ]; then
    pkg="$TD/pkg.tar.age"
    if [ -z "${O[ssh-src]:-}" ] || [[ "${O[ssh-src]}" == -* ]] || ! ssh -o BatchMode=yes -- "${O[ssh-src]}" "export ${O[date]}" > "$pkg" || [ ! -s "$pkg" ]; then
      die "ssh package fetch failed or invalid --ssh-src" 2
    fi
  fi
  age -d -i "$ident" -o "$TD/pkg.tar" "$pkg" || die "outer age decrypt failed"
  safe_untar "$TD/pkg.tar" "$tgt"
  jq -e '(.sources | length) > 0' "$tgt/package-manifest.json" >/dev/null || die "not a package: no sources in its manifest"
  if [ -n "$s3_ep" ]; then
    printf '[RST]\ntype = s3\nprovider = Other\nforce_path_style = true\nendpoint = %s\naccess_key_id = %s\nsecret_access_key = %s\n' "${s3_ep%/}" "${O[s3-restore-ak]:-}" "${O[s3-restore-sk]:-}" > "$TD/rclone.conf"
    export RCLONE_CONFIG="$TD/rclone.conf"
  fi
  local src sha cu rel fp extra sf cname db got bd bn rb rf bao_e tf_e
  while IFS=$'\t' read -r src sha cu rel; do
    fp="$tgt/$rel"
    [ -f "$fp" ] || die "missing file: $src"
    echo "$sha  $fp" | sha256sum -c --status - || die "checksum mismatch: $src"
    extra='{}'
    if [[ "$rel" == ssh/*.tar.age ]]; then
      age -d -i "$ident" "$fp" | zstd -d -q > "$TD/in.tar" || die "inner decrypt/decompress failed: $src"
      safe_untar "$TD/in.tar" "$tgt/unpacked/$src"
      if [ -n "${O[pg-container]:-}" ]; then
        : > "$TD/pg.jsonl"
        while IFS= read -r sf; do
          cname="$(basename "$(dirname "$sf")")"
          db="${O[pg-db-prefix]}${src}_${cname}"
          docker exec "${O[pg-container]}" createdb -U "${O[pg-user]}" "$db" || die "refusing restore: cannot create a new database $db"
          docker exec -i "${O[pg-container]}" psql -v ON_ERROR_STOP=1 -U "${O[pg-user]}" -d "$db" < "$sf" >/dev/null || die "pg restore failed: $cname"
          got="$(docker exec "${O[pg-container]}" psql -U "${O[pg-user]}" -d "$db" -Atc "$PG_SQL")"
          [ ! -f "$(dirname "$sf")/postgres_counts.txt" ] || [ "$got" = "$(cat "$(dirname "$sf")/postgres_counts.txt")" ] || die "pg row count mismatch: $cname"
          jq -nc --arg c "$cname" --arg g "$got" '{($c):($g|split("\n")|map(select(length>0)|split(":")|{(.[0]):(.[1]|tonumber)})|add//{})}' >> "$TD/pg.jsonl"
        done < <(find "$tgt/unpacked/$src" -type f -name postgres.sql \( -path '*/postgres/*/postgres.sql' -o -path '*/databases/*/postgres.sql' \) | sort)
        [ ! -s "$TD/pg.jsonl" ] || extra="$(jq -s '{db_row_counts:(add//{})}' "$TD/pg.jsonl")"
      fi
      if [ -n "${O[redis-container]:-}" ] && [ -d "$tgt/unpacked/$src/redis" ]; then
        while IFS= read -r rf; do
          if ! docker cp "$rf" "${O[redis-container]}:/data/dump.rdb" >/dev/null || ! docker restart "${O[redis-container]}" >/dev/null; then
            die "redis restore failed"
          fi
          for _ in $(seq 1 20); do docker exec "${O[redis-container]}" redis-cli ping >/dev/null 2>&1 && break; sleep 1; done
          extra="$(jq -nc --argjson e "$extra" --arg r "$(basename "$(dirname "$rf")")" --argjson c "$(docker exec "${O[redis-container]}" redis-cli DBSIZE)" '$e + {redis_dbsize:((($e.redis_dbsize//{}) + {($r):$c}))}')"
        done < <(find "$tgt/unpacked/$src/redis" -type f -name dump.rdb | sort)
      fi
      if [ -n "$s3_ep" ] && [ -d "$tgt/unpacked/$src/buckets" ]; then
        : > "$TD/bk.jsonl"
        for bd in "$tgt/unpacked/$src"/buckets/*; do
          [ -d "$bd" ] || continue
          bn="$(basename "$bd")"
          rb="${O[s3-restore-bucket-prefix]}$bn"
          rclone lsjson --dirs-only "RST:" | jq -e --arg b "$rb" 'all(.[]; .Name != $b)' >/dev/null || die "refusing restore: bucket $rb exists, or the buckets cannot be listed"
          if ! rclone mkdir "RST:$rb" >/dev/null || ! rclone copy --immutable "$bd" "RST:$rb" >/dev/null || ! rclone check --size-only "$bd" "RST:$rb" >/dev/null 2>&1; then
            die "s3 restore failed: $rb"
          fi
          jq -nc --arg b "$bn" --argjson c "$(find "$bd" -type f | wc -l)" '{($b):$c}' >> "$TD/bk.jsonl"
        done
        extra="$(jq -s --argjson e "$extra" '$e + {bucket_object_counts:(add//{})}' "$TD/bk.jsonl")"
      fi
    elif [[ "$rel" == owner/openbao/*.snap.age ]]; then
      age -d -i "$ident" -o "$TD/bao.snap" "$fp" || die "openbao decrypt failed"
      safe_untar "$TD/bao.snap" "$TD/bao_$src"
      [ -f "$TD/bao_$src/SHA256SUMS.sealed" ] || die "openbao seal missing"
      (cd "$TD/bao_$src" && sha256sum -c --status SHA256SUMS) || die "openbao SHA256SUMS check failed"
      extra="$(jq -ec '(.Index // .index // 0) as $idx | select($idx > 0) | {raft_index:$idx}' "$TD/bao_$src/meta.json")" || die "openbao meta index <= 0"
      if [ -n "${O[openbao-verify-image]:-}" ] && [ -n "${O[openbao-unseal-key-file]:-}" ]; then
        bao_e="$(verify_openbao_snap "$TD/bao.snap" "${O[openbao-verify-image]}" "${O[openbao-unseal-key-file]}")"
        extra="$(jq -nc --argjson a "$extra" --argjson b "$bao_e" '$a + $b')"
      fi
    elif [[ "$rel" == owner/tfstate/* ]]; then
      jq -e '(type=="object") and (has("resources")|not) and (has("version")|not) and (has("outputs")|not) and ((.encrypted_data|type)=="string") and ((.encrypted_data|length)>0) and ((.meta|type)=="object") and ((.meta|length)>0)' "$fp" >/dev/null || die "tfstate not encrypted envelope: $rel"
      extra='{"tfstate_encrypted":true}'
      if [ -n "${O[tfstate-key-file]:-}" ]; then
        tf_kf="${O[tfstate-key-file]}"
        [[ "$rel" != owner/tfstate/stacks/30-apps/staging/* ]] || [ -z "${O[tfstate-nonprod-key-file]:-}" ] || tf_kf="${O[tfstate-nonprod-key-file]}"
        tf_e="$(verify_tfstate_decrypt "$fp" "$rel" "$tf_kf")"
        extra="$tf_e"
      fi
    elif [[ "$rel" == owner/1password/*.age ]]; then
      if [[ "$rel" == *.json.zst.age ]]; then
        extra="$(age -d -i "$ident" "$fp" | zstd -d -q | jq -ec 'select(type == "object" and ((.vaults // []) | length) > 0) | {vault_count: (.vaults | length)}')" || die "1password decrypt/validate failed: $rel"
      else
        extra="$(jq -nc --argjson b "$(age -d -i "$ident" "$fp" | wc -c)" 'select($b > 0) | {decrypted_bytes: $b}')" || die "1password decrypt failed: $rel"
      fi
    elif [[ "$rel" == owner/d1-ledger/*.sql.gz ]]; then
      mkdir -p "$tgt/unpacked"
      extra="$(gzip -dc "$fp" | python3 -c "import json,sqlite3,sys
with sqlite3.connect(sys.argv[1]) as c:
  c.executescript(sys.stdin.read())
  print(json.dumps({'d1_rows':{t:c.execute(f'SELECT count(*) FROM {t}').fetchone()[0] for t in ('sla_hourly','schedules')}}))" "$tgt/unpacked/d1-ledger.sqlite3")"
    elif [ "$rel" = "git-bundle/repo.bundle" ]; then
      if ! git init --bare -q "$TD/bare.git" || ! git -C "$TD/bare.git" bundle verify "$fp" >/dev/null 2>&1; then
        die "git bundle verify failed"
      fi
      extra='{"git_bundle_verified":true}'
    fi
    jq -nc --arg s "$src" --argjson z "$(stat -c '%s' "$fp")" --arg h "$sha" --arg c "$cu" --argjson x "$extra" '{source:$s,size:$z,sha256:$h,copy_utc:$c,verified:true} + $x' >> "$TD/ver.jsonl"
  done < <(jq -r '.sources[] | [.source, .sha256, (.copy_utc // ""), .path] | @tsv' "$tgt/package-manifest.json")
  mkdir -p "$(dirname "$rep")"
  jq -s --slurpfile m "$tgt/package-manifest.json" --arg h "$(sha256sum "$pkg" | awk '{print $1}')" '($m[0].missing // []) as $mi | {ok:($mi == []),missing:$mi,copy_date:($m[0].created_utc // ""),sha256:$h,counts:{sources:length,verified:length},sources:.}' "$TD/ver.jsonl" | tee "$rep"
  jq -e '(.missing // []) == []' "$tgt/package-manifest.json" >/dev/null || { CLEAN_TGT=""; die "restored what was there, but this package is incomplete: see .missing in the report"; }
}

cmd_load() {
  declare -A O=([pg-user]=postgres) DBMAP=()
  while [ "$#" -ge 2 ]; do
    case "$1" in
      --pg-db-map) DBMAP["${2%%=*}"]="${2#*=}" ;;
      --restore-dir|--pg-container|--pg-user|--s3-endpoint|--s3-ak|--s3-sk|--s3-sk-file|--report) O["${1#--}"]="$2" ;;
      *) die "unknown load flag: $1" 2 ;;
    esac
    shift 2
  done
  if [ "$#" -ne 0 ] || [ ! -d "${O[restore-dir]:-}/unpacked" ] || [ -z "${O[report]:-}" ]; then
    die "usage: load --restore-dir <dir> --report <file> [--pg-container ...] [--s3-endpoint ...]" 2
  fi
  local rdir="${O[restore-dir]}" s3_ep="${O[s3-endpoint]:-}" s3_sk="${O[s3-sk]:-}" sf cname db exists n_tbl bd bn bkt_list got
  [ -z "${O[s3-sk-file]:-}" ] || s3_sk="$(tr -d '\r\n' < "${O[s3-sk-file]}")"
  TD="$(mktemp -d)"; : > "$TD/pg.jsonl"; : > "$TD/bk.jsonl"
  mapfile -t pg_files < <(find "$rdir/unpacked" -type f -name postgres.sql \( -path '*/postgres/*/postgres.sql' -o -path '*/databases/*/postgres.sql' \) | sort)
  mapfile -t s3_dirs < <(find "$rdir/unpacked" -mindepth 3 -maxdepth 3 -type d -path '*/buckets/*' | sort)
  if [ -n "${O[pg-container]:-}" ] && [ "${#pg_files[@]}" -gt 0 ]; then
    for sf in "${pg_files[@]}"; do
      cname="$(basename "$(dirname "$sf")")"; db="${DBMAP[$cname]:-$cname}"
      exists="$(docker exec "${O[pg-container]}" psql -U "${O[pg-user]}" -d postgres -Atc "SELECT 1 FROM pg_database WHERE datname='$db'")"
      if [ "$exists" = "1" ]; then
        n_tbl="$(docker exec "${O[pg-container]}" psql -U "${O[pg-user]}" -d "$db" -Atc "SELECT count(*) FROM information_schema.tables WHERE table_schema='public'")"
        [ "$n_tbl" -eq 0 ] || die "refusing load: target database $db holds $n_tbl table(s)" 2
      fi
    done
  fi
  if [ -n "$s3_ep" ] && [ "${#s3_dirs[@]}" -gt 0 ]; then
    printf '[RST]\ntype = s3\nprovider = Other\nforce_path_style = true\nendpoint = %s\naccess_key_id = %s\nsecret_access_key = %s\n' "${s3_ep%/}" "${O[s3-ak]:-}" "$s3_sk" > "$TD/rclone.conf"
    export RCLONE_CONFIG="$TD/rclone.conf"
    bkt_list="$(rclone lsjson --dirs-only "RST:")" || die "cannot list target buckets" 2
    for bd in "${s3_dirs[@]}"; do
      bn="$(basename "$bd")"
      if jq -e --arg b "$bn" 'any(.[]; .Name == $b)' <<<"$bkt_list" >/dev/null; then
        [ "$(rclone lsjson --files-only -R "RST:$bn" | jq 'length')" -eq 0 ] || die "refusing load: target bucket $bn is not empty" 2
      fi
    done
  fi
  if [ -n "${O[pg-container]:-}" ]; then
    for sf in "${pg_files[@]}"; do
      cname="$(basename "$(dirname "$sf")")"; db="${DBMAP[$cname]:-$cname}"
      [ "$(docker exec "${O[pg-container]}" psql -U "${O[pg-user]}" -d postgres -Atc "SELECT 1 FROM pg_database WHERE datname='$db'")" = "1" ] || docker exec "${O[pg-container]}" createdb -U "${O[pg-user]}" "$db" >/dev/null
      docker exec -i "${O[pg-container]}" psql -v ON_ERROR_STOP=1 -U "${O[pg-user]}" -d "$db" < "$sf" >/dev/null || die "pg load failed: $db"
      got="$(docker exec "${O[pg-container]}" psql -U "${O[pg-user]}" -d "$db" -Atc "$PG_SQL")"
      [ ! -f "$(dirname "$sf")/postgres_counts.txt" ] || [ "$got" = "$(cat "$(dirname "$sf")/postgres_counts.txt")" ] || die "pg row count mismatch after load: $db"
      jq -nc --arg c "$db" --arg g "$got" '{($c):($g|split("\n")|map(select(length>0)|split(":")|{(.[0]):(.[1]|tonumber)})|add//{})}' >> "$TD/pg.jsonl"
    done
  fi
  if [ -n "$s3_ep" ]; then
    for bd in "${s3_dirs[@]}"; do
      bn="$(basename "$bd")"
      if ! rclone mkdir "RST:$bn" >/dev/null || ! rclone copy --immutable "$bd" "RST:$bn" >/dev/null || ! rclone check --size-only "$bd" "RST:$bn" >/dev/null 2>&1; then
        die "s3 load failed: $bn"
      fi
      jq -nc --arg b "$bn" --argjson c "$(find "$bd" -type f | wc -l)" '{($b):$c}' >> "$TD/bk.jsonl"
    done
  fi
  mkdir -p "$(dirname "${O[report]}")"
  jq -n --slurpfile p "$TD/pg.jsonl" --slurpfile b "$TD/bk.jsonl" '{ok:true,databases:($p|add//{}),buckets:($b|add//{})}' | tee "${O[report]}"
}

cmd="${1:-}"
shift || true
case "$cmd" in
  show-policy) printf 'STALE_HOURS=%s\nOP_STALE_HOURS=%s\nMIN_FREE_DEF=%s\nQUOTA_DEF=%s\nPROD_BACKUP_INTERVAL_HOURS=%s\nPROD_BACKUP_MAX_RUN_HOURS=%s\nNONPROD_BACKUP_INTERVAL_HOURS=%s\nNONPROD_BACKUP_MAX_RUN_HOURS=%s\nAUTO_INTEGRITY_VERIFY_HOURS=%s\n' "$STALE_HOURS" "$OP_STALE_HOURS" "$MIN_FREE_DEF" "$QUOTA_DEF" "$PROD_BACKUP_INTERVAL_HOURS" "$PROD_BACKUP_MAX_RUN_HOURS" "$NONPROD_BACKUP_INTERVAL_HOURS" "$NONPROD_BACKUP_MAX_RUN_HOURS" "$AUTO_INTEGRITY_VERIFY_HOURS" ;;
  setup) cmd_setup "$@" ;;
  daily-run | export) cmd_store "$cmd" "$@" ;;
  restore) cmd_restore "$@" ;;
  load) cmd_load "$@" ;;
  *) die "usage: storage_backup.sh <show-policy|setup|daily-run|export|restore|load> ..." 2 ;;
esac
