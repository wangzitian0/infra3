# What checks the sources

Written by `python3 formal/model/grounding.py --write`. Do not edit. This page reads code: it shows that a test or a reading names a source, not that the check is a good one. The verdicts are on the [proof board](Proof.md).

Sources in use that something outside the graph checks: 7 of 12.

| Source | Kind | Says | Checked by |
|---|---|---|---|
| `alert_daily_backup_stale_hours` | value | alert_daily_backup_stale_hours is 48 | tests/test_design_values.py |
| `alert_weekly_backup_stale_hours` | value | alert_weekly_backup_stale_hours is 192 | tests/test_design_values.py |
| `worm_retention_days` | value | worm_retention_days is 30 | tests/test_design_values.py |
| `code_prod_backup_period_hours` | value | code_prod_backup_period_hours is 24 | tests/test_design_values.py |
| `code_prod_backup_max_run_hours` | value | code_prod_backup_max_run_hours is 2 | tests/test_design_values.py |
| `code_nonprod_backup_period_hours` | value | code_nonprod_backup_period_hours is 168 | tests/test_design_values.py |
| `code_nonprod_backup_max_run_hours` | value | code_nonprod_backup_max_run_hours is 6 | tests/test_design_values.py |
| `every_backup_run_lands` | assumption | Every scheduled backup run reaches the off-site copy. | **nothing yet** |
| `worm_lock_enabled` | assumption | The off-site bucket lock is on. | **nothing yet** |
| `prod_loss` | rule | Production data lost is at most one backup interval plus the time a backup takes to land. | **nothing yet** |
| `nonprod_loss` | rule | Non-production data lost is at most one backup interval plus the time a backup takes to land. | **nothing yet** |
| `locked_copy` | rule | With the lock on, a copy survives any machine credential for its retention. | **nothing yet** |

Sources that nothing stands on yet: 13.
