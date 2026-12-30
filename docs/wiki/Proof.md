# Proof board

Written by `python -I formal/engine/graph.py --write`. Do not edit. What the states mean: `formal/intent/GOAL.md`. What checks the sources: [Grounding](Grounding.md).

| Kind | Hold | Of |
|---|---|---|
| milestone | 0 | 23 |
| requirement | 0 | 23 |
| claim | 6 | 9 |
| promise | 7 | 8 |
| rule | 7 | 7 |
| assumption | 9 | 9 |
| value | 69 | 69 |

## Waiting for the owner: 38 proposed lines

| Line | Kind | Says | Formula | If approved |
|---|---|---|---|---|
| `every_hot_copy_lands` | assumption | Every scheduled hot copy completes. | `every_hot_copy_lands` | a premise |
| `hot_loss` | rule | Restoring from a hot copy loses at most one hot-copy interval. | `implies(every_hot_copy_lands, plane_alive_hours_of_data_lost <= hot_copy_period_hours)` | a premise |
| `nonprod_loss` | rule | Non-production data lost is at most the stale-backup alert time plus one backup interval plus the time a backup takes to land. | `implies(stale_alert_repaired_by_next_run, nonprod_hours_lost <= alert_weekly_backup_stale_hours + code_nonprod_backup_period_hours + code_nonprod_backup_max_run_hours)` | a premise |
| `MOD-08.hot-copy` | promise | A hot copy of production data is taken at least every hour and kept at least 3 days. | `0 < hot_copy_period_hours <= 1 and hot_copy_kept_days >= 3` | **gap** nothing it stands on speaks of hot_copy_kept_days, hot_copy_period_hours |
| `MOD-08.nonprod-schedule` | promise | Non-production is backed up every 168 hours, a run lands within 6 hours, and a newest copy older than 192 hours raises an alert. | `code_nonprod_backup_period_hours == 168 and 0 < code_nonprod_backup_max_run_hours <= 6 and alert_weekly_backup_stale_hours == 192` | **derived** |
| `R-021.hot-kept` | claim | Hot copies are kept for at least 3 days. | `hot_copy_kept_days >= 3` | **blocked** follows, but stands on MOD-08.hot-copy (gap) |
| `R-021.plane-alive-restore` | claim | If production data is damaged while the management plane survives, production is back from a hot copy within 1 hour. | `plane_alive_hours_to_restore <= 1` | **gap** nothing it stands on speaks of plane_alive_hours_to_restore |
| `R-021.nonprod-loss` | claim | At most 168 hours of non-production data are lost. | `nonprod_hours_lost <= 168` | **gap** what it stands on allows nonprod_hours_lost = 366 |
| `R-021.stale-alert` | claim | A stale backup alerts after one run could have finished and within two periods. | `code_prod_backup_period_hours + code_prod_backup_max_run_hours < alert_daily_backup_stale_hours <= 2 * code_prod_backup_period_hours and code_nonprod_backup_period_hours + code_nonprod_backup_max_run_hours < alert_weekly_backup_stale_hours <= 2 * code_nonprod_backup_period_hours` | **derived** |
| `alert_chats_are_separate` | assumption | The evaluator delivers through the chat app, not one shared webhook, and the production, non-production and report chats are three different chats. | `alert_chats_are_separate` | a premise |
| `MOD-05.stopped-service-alerts` | promise | The evaluator raises an alert each time a part of a shared service, the deploy console or a pinned production app stops. | `stopped_shared_service_is_alerted and every_app_outage_is_alerted and stopped_deploy_console_is_alerted` | **gap** what it stands on allows stopped_shared_service_is_alerted = no, every_app_outage_is_alerted = no, stopped_deploy_console_is_alerted = no |
| `MOD-05.foundations-watched` | promise | The evaluator raises an alert when the physical host, one of its rescue paths or ops00 stops. | `silent_physical_host_is_alerted and closed_rescue_path_is_alerted and silent_ops00_is_alerted` | **gap** what it stands on allows silent_physical_host_is_alerted = no, closed_rescue_path_is_alerted = no, silent_ops00_is_alerted = no |
| `MOD-08.outside-probes` | promise | The watchdog outside the house raises an alert when the home or a public production address stops answering. | `stopped_home_is_alerted and stopped_production_route_is_alerted` | **derived** |
| `MOD-08.external-machines-unwatched` | promise | Neither the monitoring at home nor the watchdog outside watches a machine outside the home that is not switched on for use. | `unactivated_external_machines_watched == 0` | **derived** |
| `MOD-08.module-signals` | promise | The monitoring gets a health or governance signal from every architecture module. | `modules_without_a_signal == 0` | **gap** what it stands on allows modules_without_a_signal = 1 |
| `MOD-08.watchdog-watched` | promise | A job on another cloud looks at the watchdog at least once a day and reports one that does not answer or has stopped checking. | `stopped_watchdog_is_reported and 0 < other_cloud_check_period_hours <= 24` | **derived** |
| `MOD-08.silent-heartbeat-unknown` | promise | The watchdog's status answer reads a heartbeat that never came or is too old, and every reading that came with it, as UNKNOWN. | `silent_heartbeat_reads_unknown and silent_monitor_readings_read_unknown` | **gap** what it stands on allows silent_heartbeat_reads_unknown = yes, silent_monitor_readings_read_unknown = no |
| `MOD-05.unread-host-unknown` | promise | A VM with no report, an old report or a missing reading is UNKNOWN, and a VM's report marks a reading that it did not take as missing. | `unread_host_reading_reads_unknown and report_marks_unread_containers_as_missing` | **gap** what it stands on allows unread_host_reading_reads_unknown = no, report_marks_unread_containers_as_missing = no |
| `MOD-08.failed-monitor-death` | promise | A monitor that goes silent after it reported a failure is alerted as silent as soon as any silent monitor. | `monitor_that_dies_after_a_failure_is_alerted` | **gap** what it stands on allows monitor_that_dies_after_a_failure_is_alerted = no |
| `MOD-08.status-view` | promise | The watchdog's status answer asks for a token. | `status_view_needs_sign_in` | **derived** |
| `MOD-08.status-view-readings` | promise | The status answer gives the current reading of every probe, VM, public route and the backup mail channel, and an active fault turns it to FAULT. | `status_view_shows_every_reading and active_fault_shows_on_the_status_view` | **gap** what it stands on allows status_view_shows_every_reading = no, active_fault_shows_on_the_status_view = no |
| `MOD-08.downtime-record` | promise | The availability record counts every silence long enough to miss a heartbeat limit as down time, and counts nothing as down while heartbeats arrive on time. | `every_silence_counts_as_down and not normal_wait_counts_as_down` | **gap** what it stands on allows every_silence_counts_as_down = no, normal_wait_counts_as_down = yes |
| `MOD-05.alert-routing` | promise | The evaluator sends a production fault to the production chat and every non-production alert to the non-production chat. | `production_faults_reach_the_production_chat and nonproduction_alerts_stay_off_the_production_chat` | **gap** what it stands on allows production_faults_reach_the_production_chat = yes, nonproduction_alerts_stay_off_the_production_chat = no |
| `MOD-08.channel-routing` | promise | The watchdog pushes production faults only, and the periodic reports go to the report chat. | `watchdog_pushes_only_production_faults and reports_stay_off_the_production_chat` | **derived** |
| `MOD-08.backup-mail` | promise | The watchdog tests the backup mail channel every 1 to 7 days and raises an alert when the channel is not set up. | `1 <= backup_mail_test_period_days <= 7 and missing_backup_mail_setup_is_alerted` | **gap** what it stands on allows backup_mail_test_period_days = 7, missing_backup_mail_setup_is_alerted = no |
| `MOD-08.backup-mail-failure` | promise | A backup mail that the mail service does not take, the test or one that stands in for the chat, raises an alert in the same check. | `failed_test_mail_is_alerted and failed_fallback_mail_is_alerted` | **gap** what it stands on allows failed_test_mail_is_alerted = yes, failed_fallback_mail_is_alerted = no |
| `R-022.ends-watched` | claim | The physical host, its rescue paths, ops00, the home, each part of a platform service, the deploy console, each pinned production app and each public route of production raise an alert every time they stop. | `silent_physical_host_is_alerted and closed_rescue_path_is_alerted and silent_ops00_is_alerted and stopped_home_is_alerted and stopped_shared_service_is_alerted and stopped_deploy_console_is_alerted and every_app_outage_is_alerted and stopped_production_route_is_alerted` | **blocked** follows, but stands on MOD-05.foundations-watched (gap), MOD-05.stopped-service-alerts (gap) |
| `R-022.external-quiet` | claim | A machine outside the home that is not switched on for use never raises a home production alert. | `unactivated_external_machines_watched == 0` | **derived** |
| `R-022.every-module-signals` | claim | Every architecture module sends the monitoring at least one health or governance signal. | `modules_without_a_signal == 0` | **blocked** follows, but stands on MOD-08.module-signals (gap) |
| `R-022.silent-monitor-alerted` | claim | When the monitoring at home goes silent, with or without a failure before, a watchdog outside the house raises an alert within 8 minutes of its last heartbeat. | `silent_monitor_is_alerted and monitor_that_dies_after_a_failure_is_alerted and monitor_heartbeat_stale_after_sec + watchdog_check_period_sec <= 480` | **blocked** follows, but stands on MOD-08.failed-monitor-death (gap) |
| `R-022.silent-watchdog-noticed` | claim | When the watchdog outside the house stops, a check on another cloud reports it. | `stopped_watchdog_is_reported` | **derived** |
| `R-022.missing-reads-unknown` | claim | A signal that is missing, incomplete or old never reads healthy: it reads UNKNOWN. | `silent_heartbeat_reads_unknown and silent_monitor_readings_read_unknown and unread_host_reading_reads_unknown and report_marks_unread_containers_as_missing` | **blocked** follows, but stands on MOD-05.unread-host-unknown (gap), MOD-08.silent-heartbeat-unknown (gap) |
| `R-022.status-view-private` | claim | The status view asks for sign-in. | `status_view_needs_sign_in` | **derived** |
| `R-022.one-status-view` | claim | One view shows the current reading of every monitored signal, every active fault included. | `status_view_shows_every_reading and active_fault_shows_on_the_status_view` | **blocked** follows, but stands on MOD-08.status-view-readings (gap) |
| `R-022.downtime-recorded` | claim | The availability record counts time with no sign of life as downtime, and not the normal wait between two heartbeats. | `every_silence_counts_as_down and not normal_wait_counts_as_down` | **blocked** follows, but stands on MOD-08.downtime-record (gap) |
| `R-022.production-chat-clean` | claim | Production fault alerts reach the production chat, and non-production alerts and periodic reports each go to their own chat. | `production_faults_reach_the_production_chat and nonproduction_alerts_stay_off_the_production_chat and watchdog_pushes_only_production_faults and reports_stay_off_the_production_chat and alert_chats_are_separate` | **blocked** follows, but stands on MOD-05.alert-routing (gap) |
| `R-022.backup-mail-proven` | claim | The backup mail channel is proven alive every 1 to 7 days, and an alert says when it cannot be. | `1 <= backup_mail_test_period_days <= 7 and missing_backup_mail_setup_is_alerted` | **blocked** follows, but stands on MOD-08.backup-mail (gap) |
| `R-022.backup-mail-failure-told` | claim | A backup mail that the mail service does not take raises an alert at once. | `failed_test_mail_is_alerted and failed_fallback_mail_is_alerted` | **blocked** follows, but stands on MOD-08.backup-mail-failure (gap) |

## Approved lines

| Line | Kind | Says | Formula | Now |
|---|---|---|---|---|
| `stale_alert_repaired_by_next_run` | assumption | When the stale-backup alert fires, the backup is repaired before the next scheduled run. | `stale_alert_repaired_by_next_run` | a premise Nothing stands on it yet. |
| `worm_lock_enabled` | assumption | The lock on the off-site bucket is on. | `worm_lock_enabled` | a premise |
| `replacement_machine_within_48h` | assumption | A machine to rebuild on is ready, and the rebuild has started, within 48 hours of losing the physical machine. | `replacement_machine_within_48h` | a premise |
| `cold_rebuild_within_24h` | assumption | On a ready machine, rebuilding the platform and loading the cold copy takes at most 24 hours. | `cold_rebuild_within_24h` | a premise |
| `stale_cold_copy_replaced_within_19h` | assumption | When the alert for a missing or stale off-site copy fires, a retry or a person reruns the backup and a good copy lands within 19 hours; the next daily run alone is too late. | `stale_cold_copy_replaced_within_19h` | a premise |
| `landed_cold_copy_restores` | assumption | A copy that landed off site can be restored. | `landed_cold_copy_restores` | a premise |
| `worker_spend_stops_at_a_hard_limit` | assumption | The digital worker cannot spend past a hard limit that its vendors enforce. | `worker_spend_stops_at_a_hard_limit` | a premise |
| `evaluator_alerts_on_time` | assumption | While a pool VM is silent and the VM that runs the evaluator is up, the report store answers, the evaluator runs its checks on schedule, and its alert channel accepts the message at the first try. | `evaluator_alerts_on_time` | a premise |
| `watchdog_alerts_on_time` | assumption | While the VM that runs the evaluator is down, the watchdog outside the house runs its checks on schedule, and its alert channel accepts the message at the first try. | `watchdog_alerts_on_time` | a premise |
| `cold_loss` | rule | If the machine is destroyed, the data lost is at most the stale-backup alert time plus one backup interval plus the time a backup takes to land. | `implies(stale_alert_repaired_by_next_run, machine_lost_hours_of_data_lost <= alert_daily_backup_stale_hours + code_prod_backup_period_hours + code_prod_backup_max_run_hours)` | a premise Nothing stands on it yet. |
| `locked_copy` | rule | With the lock on, no machine credential can remove a cold copy before its retention ends. | `implies(worm_lock_enabled, days_a_cold_copy_survives >= worm_retention_days)` | a premise |
| `cold_restore` | rule | Coming back from the cold copy takes at most 48 hours until the rebuild starts plus 24 hours to rebuild and load, if the landed copy restores. | `implies(replacement_machine_within_48h and cold_rebuild_within_24h and landed_cold_copy_restores, machine_lost_hours_to_restore <= 48 + 24)` | a premise |
| `silent_failure_loss` | rule | With a stale copy alerted and replaced, the data lost is at most the alert time plus 19 hours to replace it plus the time a backup takes to land, if the landed copy restores. | `implies(stale_cold_copy_replaced_within_19h and landed_cold_copy_restores, machine_lost_hours_of_data_lost <= alert_missing_cold_copy_hours + 19 + code_prod_backup_max_run_hours)` | a premise |
| `health_report_gap` | rule | While a pool VM stays up, with a read that hangs cut off so that the report still leaves, and a run that is over before the next is due, two successive sends are at most the period, the timer's starting slack and the longest run apart. A report lost on the way is a missing report. | `implies(report_leaves_when_a_read_hangs and pool_vms_without_health_reporter == 0 and host_report_run_max_sec < host_report_period_sec, health_report_gap_sec <= host_report_period_sec + host_report_timer_slack_sec + host_report_run_max_sec)` | a premise |
| `silent_server_alert_delay` | rule | While the VM that runs the evaluator is up, a pool VM other than the sandbox that stops reporting is alerted at most the stale-report line plus the evaluator's checks before it sends after its last report. | `implies(evaluator_alerts_on_time and silent_server_is_alerted, server_silence_to_alert_sec <= host_report_stale_after_sec + alert_check_period_sec * alert_checks_before_send)` | a premise |
| `silent_monitor_alert_delay` | rule | When the VM that runs the evaluator stops, the watchdog outside the house alerts at most one report gap, the stale-heartbeat line and one watchdog interval after that VM's last report. | `implies(watchdog_alerts_on_time and silent_monitor_is_alerted, monitor_silence_to_alert_sec <= health_report_gap_sec + monitor_heartbeat_stale_after_sec + watchdog_check_period_sec)` | a premise |
| `MOD-08.cold-schedule` | promise | Production is backed up off-site every 24 hours, a run lands within 2 hours, and a newest copy older than 48 hours raises an alert. | `code_prod_backup_period_hours == 24 and 0 < code_prod_backup_max_run_hours <= 2 and alert_daily_backup_stale_hours == 48` | **derived** |
| `MOD-08.cold-missing-alert` | promise | An alert fires when no new good copy of a source has reached an off-site package for 27 hours, including when a run fails or is skipped. | `code_prod_backup_period_hours + code_prod_backup_max_run_hours < alert_missing_cold_copy_hours <= 27` | **derived** |
| `MOD-08.cold-retention` | promise | Cold copies stay locked for at least 30 days. | `worm_retention_days >= 30` | **derived** |
| `MOD-08.storage-lines` | promise | The disk warning line is 75 % and the automatic cleanup line is 85 %; growth is planned at 5 % a day and the operator's reaction at 2 days. | `alert_warn_pct == 75 and storage_halt_pct == 85 and max_daily_ingest_growth_pct == 5 and operator_reaction_days == 2` | **derived** |
| `MOD-08.health-reporter` | promise | Every pool VM runs the health reporter so that a report leaves even when a read hangs and can be killed, a run is over before the next is due, and the timer's period, its starting slack and the longest run it allows add up to at most 60 seconds. | `report_leaves_when_a_read_hangs and pool_vms_without_health_reporter == 0 and 0 <= host_report_timer_slack_sec and 0 <= host_report_run_max_sec < host_report_period_sec and host_report_period_sec + host_report_timer_slack_sec + host_report_run_max_sec <= 60` | **derived** |
| `MOD-05.silent-server-alerts` | promise | An incomplete report of any pool VM, and a report of a pool VM other than the sandbox that is missing or more than 300 seconds old, raise an alert once 3 checks in a row, 60 seconds apart, have seen it. | `host_report_stale_after_sec == 300 and alert_check_period_sec == 60 and alert_checks_before_send == 3 and silent_server_is_alerted and incomplete_report_is_alerted` | **derived** |
| `MOD-05.silent-sandbox-alerts` | promise | A silent sandbox raises the same alert as any other pool VM. | `silent_sandbox_is_alerted` | **gap** what it stands on allows silent_sandbox_is_alerted = no Known: A silent sandbox raises no alert: it only shows as UNKNOWN, because stopping it or rolling it back is normal (wangzitian0/infra3#145). Either the owner rewords the need to leave out a sandbox that is stopped on purpose, or the alert is built (wangzitian0/infra3#410). |
| `MOD-08.monitor-watched` | promise | The watchdog outside the house looks every 300 seconds and raises an alert when the evaluator's heartbeat is more than 180 seconds old. | `monitor_heartbeat_stale_after_sec == 180 and watchdog_check_period_sec == 300 and silent_monitor_is_alerted` | **derived** |
| `R-021.machine-lost-loss` | claim | If the physical machine is destroyed, at most 48 hours of production data are lost. | `machine_lost_hours_of_data_lost <= 48` | **derived** |
| `R-021.cold-kept` | claim | No machine credential can remove a cold copy for 30 days. | `days_a_cold_copy_survives >= 30` | **derived** |
| `R-021.machine-lost-restore` | claim | If the physical machine is destroyed, production is back from the cold copy within 72 hours. | `machine_lost_hours_to_restore <= 72` | **derived** |
| `R-021.plane-alive-loss` | claim | If production data is damaged while the management plane survives, at most 1 hour of data is lost. | `plane_alive_hours_of_data_lost <= 1` | **gap** nothing it stands on speaks of plane_alive_hours_of_data_lost Known: Hourly copies arrive with Storage00 (#301), by the owner's choice; until then the newest hot copy can be 26 hours old. |
| `R-023.warn-before-cleanup` | claim | A disk warning precedes the automatic cleanup line by the planned reaction time at the planned daily growth. | `alert_warn_pct + max_daily_ingest_growth_pct * operator_reaction_days <= storage_halt_pct` | **derived** |
| `R-023.health-report-every-minute` | claim | Every pool VM sends a health report every minute. | `pool_vms_without_health_reporter == 0 and health_report_gap_sec <= 60` | **derived** |
| `R-023.silent-vm-alerted` | claim | A pool VM whose report is missing 3 times in a row, or is incomplete, raises an alert before a fourth report is due (240 seconds after the last one). | `incomplete_report_is_alerted and server_silence_to_alert_sec <= 240 and monitor_silence_to_alert_sec <= 240` | **gap** what it stands on allows incomplete_report_is_alerted = yes, server_silence_to_alert_sec = 480, monitor_silence_to_alert_sec = 540 Known: The alert leaves up to 480 seconds after the last report, when at least 7 reports are already missing, not 3, and up to 540 seconds for the VM that runs the evaluator: a report is stale only above 300 seconds and the evaluator then sends at its third check. The design closes this (wangzitian0/infra3#431). |
| `R-023.silent-sandbox-alerted` | claim | The digital worker's sandbox is no exception: its missing report raises the alert too. | `silent_sandbox_is_alerted` | **blocked** follows, but stands on MOD-05.silent-sandbox-alerts (gap) |
| `R-023.worker-spend-capped` | claim | The digital worker cannot spend past a hard limit that its vendors enforce. | `worker_spend_stops_at_a_hard_limit` | **derived** |

## Each requirement

| Requirement | Says | Due at | Now | If the proposals pass | Not stated |
|---|---|---|---|---|---|
| `R-001` | Separation of Powers and Anti-Self-Lockout Sovereignty | `V-M1-01` | **open** no part yet; not approved as stated in full | **open** no part yet; not approved as stated in full |  |
| `R-002` | Full-Plane Rapid Reversion SLA | `V-M2-08` | **open** no part yet; not approved as stated in full | **open** no part yet; not approved as stated in full |  |
| `R-003` | Downtime Budget, Empirical Priors, and Anti-Overengineering Floor | `V-M2-09` | **open** no part yet; not approved as stated in full | **open** no part yet; not approved as stated in full |  |
| `R-004` | Dual Outbound Rescue Channels and Local Fail-Closed Auth | `V-M1-01` | **open** no part yet; not approved as stated in full | **open** no part yet; not approved as stated in full |  |
| `R-005` | Rescue Base Excluded from IaC and Manual Auto-Rollback Lock | `V-M2-01` | **open** no part yet; not approved as stated in full | **open** no part yet; not approved as stated in full |  |
| `R-008` | Zero-Client Browser Rescue, Mobile Terminal, and VPN-Free Corporate Access | `V-M1-01` | **open** no part yet; not approved as stated in full | **open** no part yet; not approved as stated in full |  |
| `R-009` | Single-Center Home Autonomy and Decoupled External VPS | `V-M3-06` | **open** no part yet; not approved as stated in full | **open** no part yet; not approved as stated in full |  |
| `R-010` | Zero Inbound WAN Exposure and No Public IPv6 RA | `V-M1-01` | **open** no part yet; not approved as stated in full | **open** no part yet; not approved as stated in full |  |
| `R-011` | Cross-Subnet, Cross-Role, and Credential Isolation | `V-M2-01` | **open** no part yet; not approved as stated in full | **open** no part yet; not approved as stated in full |  |
| `R-012` | Single Source of Truth, Private Internal DNS, and Bijective Naming | `V-M1-01` | **open** no part yet; not approved as stated in full | **open** no part yet; not approved as stated in full |  |
| `R-013` | Four-Vault Secret SSOT, tmpfs Injection, and 1Password Backoff Quota Guard | `V-M2-03` | **open** no part yet; not approved as stated in full | **open** no part yet; not approved as stated in full |  |
| `R-015` | App SDK Environment Contract Compatibility and Legacy Auth Retirement | `V-M2-07` | **open** no part yet; not approved as stated in full | **open** no part yet; not approved as stated in full |  |
| `R-016` | Two-Touch Component Replaceability and Three-Source Zero-State Rebuild | `V-M2-10` | **open** no part yet; not approved as stated in full | **open** no part yet; not approved as stated in full |  |
| `R-017` | Public-Repository Anti-Poisoning, Hygiene, and 12-Path Engine Trust Root | `V-M1-01` | **open** no part yet; not approved as stated in full | **open** no part yet; not approved as stated in full |  |
| `R-018` | Single Production Pointer, Tagging, and Zero Production Touch on Merge to main | `V-M1-01` | **open** no part yet; not approved as stated in full | **open** no part yet; not approved as stated in full |  |
| `R-019` | Unattended Cold-Boot Self-Healing | `V-M2-10` | **open** no part yet; not approved as stated in full | **open** no part yet; not approved as stated in full |  |
| `R-020` | Declarative Release Train, Same-Digest Promotion, and Read-Only Production Hooks | `V-M2-07` | **open** no part yet; not approved as stated in full | **open** no part yet; not approved as stated in full |  |
| `R-021` | Deletion Protection, Dedicated Storage, and T-1 Immutable WORM Backups | `V-M3-03` | **open** 3 of 4 parts derived; not approved as stated in full | **open** 4 of 8 parts derived; not approved as stated in full | Kept VMs cannot be deleted by accident; disposable ones are rebuildable from code.; Only the owner controls the backup account, and a cold copy stays locked longer than verifying it plus restoring from it.; Mount check and 200 GiB headroom before writing; object store and driver capability limits. |
| `R-022` | Single-Page Status Summary, Topological Monitoring, and Anti-Silent-Failure Heartbeat Chain | `V-M2-09` | **open** no part yet; not approved as stated in full | **open** 3 of 12 parts derived; not approved as stated in full | means: how the watched ends are picked (a dependency graph's roots and top services).; means: the watchdog's place (Cloudflare D1), its three tables, their bucket width and row size, and 100 years of rows within 500 MB; no key-value store.; means: heartbeat interval x misses <= stale window < watchdog interval, with as many misses as the retry count.; undecided bound: detection of a P0 fault plus a person's reaction within the single-incident recovery budget.; means: the report job may not write the repository.; means: probe debounce, cascade suppression, read-only access, the free plan's daily quotas, a cap on mails, and fixed words on public pages.; means: which page shows the view; it is tied to no dashboard component.; means: the three names OK, FAULT and UNKNOWN for how a signal reads. |
| `R-023` | Storage Watermarks, Host Runtime Liveness, and Upstream Spend Caps | `V-M2-09` | **open** 3 of 5 parts derived; not approved as stated in full | **open** 3 of 5 parts derived; not approved as stated in full |  |
| `R-024` | Zero-Intrusion Internal VM Expansion and Single-Layer Control | `V-M2-02` | **open** no part yet; not approved as stated in full | **open** no part yet; not approved as stated in full |  |
| `R-025` | Control-Plane Custom Glue Ceiling and Open-Source Reuse | `V-M3-07` | **open** no part yet; not approved as stated in full | **open** no part yet; not approved as stated in full |  |
| `R-026` | Single-Layer Memory Overcommit, Capacity Bounds, Tiered Storage, and Reversible Cutover | `V-M2-01` | **open** no part yet; not approved as stated in full | **open** no part yet; not approved as stated in full |  |

## Each milestone

| Milestone | Says | Due at | Now | If the proposals pass | Not stated |
|---|---|---|---|---|---|
| `V-M1-01` | Bare-metal host, dual rescue doors, and out-of-pool ops00 baseline | `V-M1-01` | **open** 0 of 7 parts derived | **open** 0 of 7 parts derived |  |
| `V-M2-01` | Pool bridge, template, state buckets, and inventory governance | `V-M2-01` | **open** 0 of 3 parts derived | **open** 0 of 3 parts derived |  |
| `V-M2-02` | Foundation pool VMs, gateway00 firewall, and bot_os golden snapshot | `V-M2-02` | **open** 0 of 1 parts derived | **open** 0 of 1 parts derived |  |
| `V-M2-03` | dokploy00 OpenBao auto-unseal retries and Swarm address | `V-M2-03` | **open** 0 of 1 parts derived | **open** 0 of 1 parts derived |  |
| `V-M2-04` | Hosted runner Access TCP, provider encapsulation, and rebuild sources | `V-M2-04` | **open** no part yet | **open** no part yet |  |
| `V-M2-05` | 10-base edge routing, 15-secrets isolation, and CI secret convergence | `V-M2-05` | **open** no part yet | **open** no part yet |  |
| `V-M2-06` | Shared telemetry, per-env RustFS, and memory swap bounds | `V-M2-06` | **open** no part yet | **open** no part yet |  |
| `V-M2-07` | Three-environment serial release train and module contract closure | `V-M2-07` | **open** 0 of 2 parts derived | **open** 0 of 2 parts derived |  |
| `V-M2-08` | Immutable backup lock target and bot externalized reversion drill | `V-M2-08` | **open** 0 of 1 parts derived | **open** 0 of 1 parts derived |  |
| `V-M2-09` | Single-page status summary, out-of-band watchdog, and runtime breakers | `V-M2-09` | **open** 0 of 3 parts derived | **open** 0 of 3 parts derived |  |
| `V-M2-10` | Cold-boot drills, three-plane rebuild, and agent-run To Do routine: barrier for M3 | `V-M2-10` | **open** 0 of 2 parts derived | **open** 0 of 2 parts derived |  |
| `V-M3-00` | One-way home-to-VPS SSH migration transport | `V-M3-00` | **open** no part yet | **open** no part yet |  |
| `V-M3-01` | Service compose migration free of hardcoded internal IPs | `V-M3-01` | **open** no part yet | **open** no part yet |  |
| `V-M3-02` | Portal migrated to Cloudflare Access with zero authentik | `V-M3-02` | **open** no part yet | **open** no part yet |  |
| `V-M3-03` | Dedicated production RustFS storage and T-1 offsite backups | `V-M3-03` | **open** 0 of 1 parts derived | **open** 0 of 1 parts derived |  |
| `V-M3-04` | Staging small-seed benchmark and reset SLA readiness | `V-M3-04` | **open** no part yet | **open** no part yet |  |
| `V-M3-05` | Production cutover routes pinned with immutable digests | `V-M3-05` | **open** no part yet | **open** no part yet |  |
| `V-M3-06` | Old VPS stopped and 7-day home autonomy soak | `V-M3-06` | **open** 0 of 1 parts derived | **open** 0 of 1 parts derived |  |
| `V-M3-07` | Dual restore drills and glue-to-compose ceiling before VPS wipe | `V-M3-07` | **open** 0 of 1 parts derived | **open** 0 of 1 parts derived |  |
| `V-M4-01` | Untrusted VPS federation via one-way WireGuard | `V-M4-01` | **open** no part yet | **open** no part yet |  |
| `V-M4-02` | Physical Mac mini replacing ops00 VM | `V-M4-02` | **open** no part yet | **open** no part yet |  |
| `V-M4-03` | Large online objects direct to Cloudflare R2 | `V-M4-03` | **open** no part yet | **open** no part yet |  |
| `V-M4-04` | Fixed egress VM and second host subnet expansion slot | `V-M4-04` | **open** no part yet | **open** no part yet |  |

## Kinds of node

| Kind | Stands on | Decided by | Grounded by |
|---|---|---|---|
| value | nothing: a source | agent | a test that reads the code and compares it with the value |
| assumption | nothing: a source | owner | a check that reads the world, on a schedule or before a deploy |
| rule | nothing: a source | owner | the owner's judgment |
| promise | value | owner | the nodes it stands on |
| claim | promise, rule, assumption | owner | the nodes it stands on |
| requirement | claim | owner | the nodes it stands on |
| milestone | requirement | owner | the nodes it stands on |
