# What checks the sources

Written by `python3 formal/model/grounding.py --write`. Do not edit. This page reads code: it shows that a test or a reading names a source, not that the check is a good one. The verdicts are on the [proof board](Proof.md).

Sources in use that something outside the graph checks: 11 of 21.

| Source | Kind | Says | Checked by |
|---|---|---|---|
| `alert_daily_backup_stale_hours` | value | alert_daily_backup_stale_hours is 48 | tests/test_design_values.py |
| `alert_weekly_backup_stale_hours` | value | alert_weekly_backup_stale_hours is 192 | tests/test_design_values.py |
| `worm_retention_days` | value | worm_retention_days is 30 | tests/test_design_values.py |
| `code_prod_backup_period_hours` | value | code_prod_backup_period_hours is 24 | tests/test_design_values.py |
| `code_prod_backup_max_run_hours` | value | code_prod_backup_max_run_hours is 2 | tests/test_design_values.py |
| `code_nonprod_backup_period_hours` | value | code_nonprod_backup_period_hours is 168 | tests/test_design_values.py |
| `code_nonprod_backup_max_run_hours` | value | code_nonprod_backup_max_run_hours is 6 | tests/test_design_values.py |
| `alert_missing_cold_copy_hours` | value | alert_missing_cold_copy_hours is 27 | **nothing yet** |
| `stale_alert_repaired_by_next_run` | assumption | When the stale-backup alert fires, the backup is repaired before the next scheduled run. | **nothing yet** |
| `worm_lock_enabled` | assumption | The lock on the off-site bucket is on. | **nothing yet** |
| `replacement_machine_within_48h` | assumption | A machine to rebuild on is ready, and the rebuild has started, within 48 hours of losing the physical machine. | **nothing yet** |
| `cold_rebuild_within_24h` | assumption | On a ready machine, rebuilding the platform and loading the cold copy takes at most 24 hours. | **nothing yet** |
| `stale_cold_copy_replaced_within_19h` | assumption | When the alert for a missing or stale off-site copy fires, a retry or a person reruns the backup and a good copy lands within 19 hours; the next daily run alone is too late. | **nothing yet** |
| `landed_cold_copy_restores` | assumption | A copy that landed off site can be restored. | **nothing yet** |
| `cold_loss` | rule | If the machine is destroyed, the data lost is at most the stale-backup alert time plus one backup interval plus the time a backup takes to land. | the owner's approval |
| `locked_copy` | rule | With the lock on, no machine credential can remove a cold copy before its retention ends. | the owner's approval |
| `cold_restore` | rule | Coming back from the cold copy takes at most 48 hours until the rebuild starts plus 24 hours to rebuild and load, if the landed copy restores. | the owner's approval |
| `silent_failure_loss` | rule | With a stale copy alerted and replaced, the data lost is at most the alert time plus 19 hours to replace it plus the time a backup takes to land, if the landed copy restores. | the owner's approval |
| `every_hot_copy_lands` | assumption | Every scheduled hot copy completes. | **nothing yet** |
| `hot_loss` | rule | Restoring from a hot copy loses at most one hot-copy interval. | **nothing yet** |
| `nonprod_loss` | rule | Non-production data lost is at most the stale-backup alert time plus one backup interval plus the time a backup takes to land. | **nothing yet** |

Sources that nothing stands on yet: 13.

## Claims that follow from a source that nothing checks

Claims that are derived, or would be when approved: 4. Those that follow only if a source that nothing checks is true: 3. The board calls them derived all the same.

| Claim | Sources under it that nothing checks |
|---|---|
| `R-021.machine-lost-loss` | `alert_missing_cold_copy_hours`, `landed_cold_copy_restores`, `stale_cold_copy_replaced_within_19h` |
| `R-021.cold-kept` | `worm_lock_enabled` |
| `R-021.machine-lost-restore` | `cold_rebuild_within_24h`, `landed_cold_copy_restores`, `replacement_machine_within_48h` |
