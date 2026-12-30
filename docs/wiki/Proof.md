# Proof board

Written by `python -I formal/engine/graph.py --write`. Do not edit. What the states mean: `formal/intent/GOAL.md`. What checks the sources: [Grounding](Grounding.md).

| Kind | Hold | Of |
|---|---|---|
| milestone | 0 | 23 |
| requirement | 0 | 23 |
| claim | 3 | 4 |
| promise | 3 | 3 |
| rule | 4 | 4 |
| assumption | 6 | 6 |
| value | 21 | 21 |

## Waiting for the owner: 9 proposed lines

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

## Approved lines

| Line | Kind | Says | Formula | Now |
|---|---|---|---|---|
| `stale_alert_repaired_by_next_run` | assumption | When the stale-backup alert fires, the backup is repaired before the next scheduled run. | `stale_alert_repaired_by_next_run` | a premise Nothing stands on it yet. |
| `worm_lock_enabled` | assumption | The lock on the off-site bucket is on. | `worm_lock_enabled` | a premise |
| `replacement_machine_within_48h` | assumption | A machine to rebuild on is ready, and the rebuild has started, within 48 hours of losing the physical machine. | `replacement_machine_within_48h` | a premise |
| `cold_rebuild_within_24h` | assumption | On a ready machine, rebuilding the platform and loading the cold copy takes at most 24 hours. | `cold_rebuild_within_24h` | a premise |
| `stale_cold_copy_replaced_within_19h` | assumption | When the alert for a missing or stale off-site copy fires, a retry or a person reruns the backup and a good copy lands within 19 hours; the next daily run alone is too late. | `stale_cold_copy_replaced_within_19h` | a premise |
| `landed_cold_copy_restores` | assumption | A copy that landed off site can be restored. | `landed_cold_copy_restores` | a premise |
| `cold_loss` | rule | If the machine is destroyed, the data lost is at most the stale-backup alert time plus one backup interval plus the time a backup takes to land. | `implies(stale_alert_repaired_by_next_run, machine_lost_hours_of_data_lost <= alert_daily_backup_stale_hours + code_prod_backup_period_hours + code_prod_backup_max_run_hours)` | a premise Nothing stands on it yet. |
| `locked_copy` | rule | With the lock on, no machine credential can remove a cold copy before its retention ends. | `implies(worm_lock_enabled, days_a_cold_copy_survives >= worm_retention_days)` | a premise |
| `cold_restore` | rule | Coming back from the cold copy takes at most 48 hours until the rebuild starts plus 24 hours to rebuild and load, if the landed copy restores. | `implies(replacement_machine_within_48h and cold_rebuild_within_24h and landed_cold_copy_restores, machine_lost_hours_to_restore <= 48 + 24)` | a premise |
| `silent_failure_loss` | rule | With a stale copy alerted and replaced, the data lost is at most the alert time plus 19 hours to replace it plus the time a backup takes to land, if the landed copy restores. | `implies(stale_cold_copy_replaced_within_19h and landed_cold_copy_restores, machine_lost_hours_of_data_lost <= alert_missing_cold_copy_hours + 19 + code_prod_backup_max_run_hours)` | a premise |
| `MOD-08.cold-schedule` | promise | Production is backed up off-site every 24 hours, a run lands within 2 hours, and a newest copy older than 48 hours raises an alert. | `code_prod_backup_period_hours == 24 and 0 < code_prod_backup_max_run_hours <= 2 and alert_daily_backup_stale_hours == 48` | **derived** |
| `MOD-08.cold-missing-alert` | promise | An alert fires when no new good copy of a source has reached an off-site package for 27 hours, including when a run fails or is skipped. | `code_prod_backup_period_hours + code_prod_backup_max_run_hours < alert_missing_cold_copy_hours <= 27` | **derived** |
| `MOD-08.cold-retention` | promise | Cold copies stay locked for at least 30 days. | `worm_retention_days >= 30` | **derived** |
| `R-021.machine-lost-loss` | claim | If the physical machine is destroyed, at most 48 hours of production data are lost. | `machine_lost_hours_of_data_lost <= 48` | **derived** |
| `R-021.cold-kept` | claim | No machine credential can remove a cold copy for 30 days. | `days_a_cold_copy_survives >= 30` | **derived** |
| `R-021.machine-lost-restore` | claim | If the physical machine is destroyed, production is back from the cold copy within 72 hours. | `machine_lost_hours_to_restore <= 72` | **derived** |
| `R-021.plane-alive-loss` | claim | If production data is damaged while the management plane survives, at most 1 hour of data is lost. | `plane_alive_hours_of_data_lost <= 1` | **gap** nothing it stands on speaks of plane_alive_hours_of_data_lost Known: Hourly copies arrive with Storage00 (#301), by the owner's choice; until then the newest hot copy can be 26 hours old. |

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
| `R-010` | Zero Inbound WAN Exposure, No Public IPv6 RA, and Outbound SMTP Block | `V-M1-01` | **open** no part yet; not approved as stated in full | **open** no part yet; not approved as stated in full |  |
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
| `R-022` | Single-Page Status Summary, Topological Monitoring, and Anti-Silent-Failure Heartbeat Chain | `V-M2-09` | **open** no part yet; not approved as stated in full | **open** no part yet; not approved as stated in full |  |
| `R-023` | Storage Watermarks, Host Runtime Liveness, and Upstream Spend Caps | `V-M2-09` | **open** no part yet; not approved as stated in full | **open** no part yet; not approved as stated in full |  |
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
