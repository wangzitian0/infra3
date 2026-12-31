# What checks the sources

Written by `python3 formal/model/grounding.py --write`. Do not edit. This page reads code: it shows that a test or a reading names a source, not that the check is a good one. The verdicts are on the [proof board](Proof.md).

Sources in use that something outside the graph checks: 95 of 109.

| Source | Kind | Says | Checked by |
|---|---|---|---|
| `alert_daily_backup_stale_hours` | value | alert_daily_backup_stale_hours is 48 | tests/test_design_values.py |
| `alert_weekly_backup_stale_hours` | value | alert_weekly_backup_stale_hours is 192 | tests/test_design_values.py |
| `worm_retention_days` | value | worm_retention_days is 30 | tests/test_design_values.py |
| `code_prod_backup_period_hours` | value | code_prod_backup_period_hours is 24 | tests/test_design_values.py |
| `code_prod_backup_max_run_hours` | value | code_prod_backup_max_run_hours is 2 | tests/test_design_values.py |
| `code_nonprod_backup_period_hours` | value | code_nonprod_backup_period_hours is 168 | tests/test_design_values.py |
| `code_nonprod_backup_max_run_hours` | value | code_nonprod_backup_max_run_hours is 6 | tests/test_design_values.py |
| `workflow_secrets_outside_the_bootstrap_list` | value | workflow_secrets_outside_the_bootstrap_list is 20 | tests/test_design_values_repo.py |
| `keys_that_can_change_something_before_a_merge` | value | keys_that_can_change_something_before_a_merge is 11 | tests/test_design_values_repo.py |
| `code_that_writes_to_the_password_manager` | value | code_that_writes_to_the_password_manager is 0 | tests/test_design_values_repo.py |
| `actions_without_a_full_commit_pin` | value | actions_without_a_full_commit_pin is 0 | tests/test_design_values_repo.py |
| `locked_paths_not_owned_by_the_owner_alone` | value | locked_paths_not_owned_by_the_owner_alone is 0 | tests/test_design_values_repo.py |
| `the_iac_gate_needs_a_green_production_plan` | value | the_iac_gate_needs_a_green_production_plan is True | tests/test_design_values_repo.py |
| `the_public_scan_is_part_of_the_required_check` | value | the_public_scan_is_part_of_the_required_check is True | tests/test_design_values_repo.py |
| `plan_comments_carry_counts_and_names_only` | value | plan_comments_carry_counts_and_names_only is True | tests/test_design_values_repo.py |
| `machines_without_converge_code` | value | machines_without_converge_code is 0 | tests/test_design_values_repo.py |
| `stack_declarations_that_put_a_new_secret_into_state` | value | stack_declarations_that_put_a_new_secret_into_state is 6 | tests/test_design_values_repo.py |
| `secrets_given_to_a_container_through_its_environment` | value | secrets_given_to_a_container_through_its_environment is 4 | tests/test_design_values_repo.py |
| `sensitive_names_the_code_puts_in_plain_settings` | value | sensitive_names_the_code_puts_in_plain_settings is 1 | tests/test_design_values_repo.py |
| `required_settings_without_a_supplier` | value | required_settings_without_a_supplier is 0 | tests/test_design_values_repo.py |
| `keys_with_another_key_standing_in` | value | keys_with_another_key_standing_in is 6 | tests/test_design_values_repo.py |
| `keys_passed_on_empty_when_missing` | value | keys_passed_on_empty_when_missing is 4 | tests/test_design_values_repo.py |
| `dependencies_on_a_layer_above` | value | dependencies_on_a_layer_above is 0 | tests/test_design_values_repo.py |
| `portal_public_address_asks_for_sign_in` | value | portal_public_address_asks_for_sign_in is True | tests/test_design_values_repo.py |
| `places_that_name_the_retired_login_system` | value | places_that_name_the_retired_login_system is 0 | tests/test_design_values_repo.py |
| `alert_missing_cold_copy_hours` | value | alert_missing_cold_copy_hours is 27 | tests/test_issue361_storage_backup.py |
| `host_report_stale_after_sec` | value | host_report_stale_after_sec is 300 | tests/test_design_values.py |
| `alert_check_period_sec` | value | alert_check_period_sec is 60 | tests/test_design_values.py |
| `alert_checks_before_send` | value | alert_checks_before_send is 3 | tests/test_design_values.py |
| `silent_server_is_alerted` | value | silent_server_is_alerted is True | tests/test_design_values.py |
| `silent_sandbox_is_alerted` | value | silent_sandbox_is_alerted is False | tests/test_design_values.py |
| `incomplete_report_is_alerted` | value | incomplete_report_is_alerted is True | tests/test_design_values.py |
| `stopped_shared_service_is_alerted` | value | stopped_shared_service_is_alerted is False | tests/test_design_values.py |
| `every_app_outage_is_alerted` | value | every_app_outage_is_alerted is True | tests/test_design_values.py |
| `stopped_deploy_console_is_alerted` | value | stopped_deploy_console_is_alerted is False | tests/test_design_values.py |
| `silent_physical_host_is_alerted` | value | silent_physical_host_is_alerted is False | tests/test_design_values.py |
| `silent_ops00_is_alerted` | value | silent_ops00_is_alerted is False | tests/test_design_values.py |
| `closed_rescue_path_is_alerted` | value | closed_rescue_path_is_alerted is False | **nothing yet** |
| `production_faults_reach_the_production_chat` | value | production_faults_reach_the_production_chat is True | tests/test_design_values.py |
| `unread_host_reading_reads_unknown` | value | unread_host_reading_reads_unknown is False | tests/test_design_values.py |
| `report_marks_unread_containers_as_missing` | value | report_marks_unread_containers_as_missing is False | tests/test_issue321_silent_ubuntu102_unknown.py |
| `nonproduction_alerts_stay_off_the_production_chat` | value | nonproduction_alerts_stay_off_the_production_chat is False | tests/test_design_values.py |
| `monitor_reads_with_an_account_that_can_write` | value | monitor_reads_with_an_account_that_can_write is True | tests/test_design_values.py |
| `monitor_posts_records_it_reads` | value | monitor_posts_records_it_reads is False | tests/test_design_values.py |
| `monitor_can_add_records_it_reads` | value | monitor_can_add_records_it_reads is True | tests/test_design_values.py |
| `monitor_is_given_a_deploy_credential` | value | monitor_is_given_a_deploy_credential is True | tests/test_design_values.py |
| `monitor_is_given_a_key_that_writes` | value | monitor_is_given_a_key_that_writes is True | tests/test_design_values.py |
| `evaluator_is_handed_its_whole_secret_path` | value | evaluator_is_handed_its_whole_secret_path is True | tests/test_design_values.py |
| `alerts_go_out_while_the_data_store_is_down` | value | alerts_go_out_while_the_data_store_is_down is True | tests/test_design_values.py |
| `evaluator_starts_while_the_data_store_is_down` | value | evaluator_starts_while_the_data_store_is_down is False | tests/test_design_values.py |
| `deployed_apps_without_a_default_alert` | value | deployed_apps_without_a_default_alert is 2 | tests/test_design_values.py |
| `alert_warn_pct` | value | alert_warn_pct is 75 | tests/test_design_values.py |
| `operator_reaction_days` | value | operator_reaction_days is 2 | tests/test_design_values.py |
| `storage_halt_pct` | value | storage_halt_pct is 85 | tests/test_design_values.py |
| `max_daily_ingest_growth_pct` | value | max_daily_ingest_growth_pct is 5 | tests/test_design_values.py |
| `pool_vms_without_health_reporter` | value | pool_vms_without_health_reporter is 0 | tests/test_design_values.py |
| `host_guard_changes_the_host_it_reports_on` | value | host_guard_changes_the_host_it_reports_on is True | tests/test_design_values.py |
| `host_report_period_sec` | value | host_report_period_sec is 30 | tests/test_design_values.py |
| `host_report_timer_slack_sec` | value | host_report_timer_slack_sec is 5 | tests/test_design_values.py |
| `host_report_run_max_sec` | value | host_report_run_max_sec is 25 | tests/test_design_values.py |
| `report_leaves_when_a_read_hangs` | value | report_leaves_when_a_read_hangs is True | tests/test_design_values.py |
| `modules_without_a_signal` | value | modules_without_a_signal is 1 | tests/test_design_values.py |
| `unactivated_external_machines_watched` | value | unactivated_external_machines_watched is 0 | tests/test_design_values.py |
| `monitor_heartbeat_stale_after_sec` | value | monitor_heartbeat_stale_after_sec is 180 | tests/test_design_values.py |
| `watchdog_check_period_sec` | value | watchdog_check_period_sec is 300 | tests/test_design_values.py |
| `silent_monitor_is_alerted` | value | silent_monitor_is_alerted is True | tests/test_design_values.py |
| `stopped_home_is_alerted` | value | stopped_home_is_alerted is True | tests/test_design_values.py |
| `stopped_production_route_is_alerted` | value | stopped_production_route_is_alerted is True | tests/test_design_values.py |
| `watchdog_pushes_only_production_faults` | value | watchdog_pushes_only_production_faults is True | tests/test_design_values.py |
| `stopped_watchdog_is_reported` | value | stopped_watchdog_is_reported is True | tests/test_design_values.py |
| `reports_stay_off_the_production_chat` | value | reports_stay_off_the_production_chat is True | tests/test_design_values.py |
| `silent_heartbeat_reads_unknown` | value | silent_heartbeat_reads_unknown is True | tests/test_design_values.py |
| `silent_monitor_readings_read_unknown` | value | silent_monitor_readings_read_unknown is False | tests/test_design_values.py |
| `other_cloud_check_period_hours` | value | other_cloud_check_period_hours is 24 | tests/test_design_values.py |
| `status_view_needs_sign_in` | value | status_view_needs_sign_in is True | tests/test_design_values.py |
| `active_fault_shows_on_the_status_view` | value | active_fault_shows_on_the_status_view is False | tests/test_design_values.py |
| `status_view_shows_every_reading` | value | status_view_shows_every_reading is False | tests/test_design_values.py |
| `monitor_that_dies_after_a_failure_is_alerted` | value | monitor_that_dies_after_a_failure_is_alerted is True | tests/test_design_values.py |
| `every_silence_counts_as_down` | value | every_silence_counts_as_down is False | tests/test_design_values.py |
| `normal_wait_counts_as_down` | value | normal_wait_counts_as_down is True | tests/test_design_values.py |
| `backup_mail_test_period_days` | value | backup_mail_test_period_days is 7 | tests/test_design_values.py |
| `failed_test_mail_is_alerted` | value | failed_test_mail_is_alerted is True | tests/test_design_values.py |
| `failed_fallback_mail_is_alerted` | value | failed_fallback_mail_is_alerted is False | tests/test_design_values.py |
| `missing_backup_mail_setup_is_alerted` | value | missing_backup_mail_setup_is_alerted is False | tests/test_design_values.py |
| `watchdog_binds_a_key_value_namespace` | value | watchdog_binds_a_key_value_namespace is False | tests/test_design_values.py |
| `report_job_can_write_repository_contents` | value | report_job_can_write_repository_contents is False | tests/test_design_values.py |
| `stale_alert_repaired_by_next_run` | assumption | When the stale-backup alert fires, the backup is repaired before the next scheduled run. | **nothing yet** |
| `worm_lock_enabled` | assumption | The lock on the off-site bucket is on. | **nothing yet** |
| `replacement_machine_within_48h` | assumption | A machine to rebuild on is ready, and the rebuild has started, within 48 hours of losing the physical machine. | **nothing yet** |
| `cold_rebuild_within_24h` | assumption | On a ready machine, rebuilding the platform and loading the cold copy takes at most 24 hours. | **nothing yet** |
| `stale_cold_copy_replaced_within_19h` | assumption | When the alert for a missing or stale off-site copy fires, a retry or a person reruns the backup and a good copy lands within 19 hours; the next daily run alone is too late. | **nothing yet** |
| `landed_cold_copy_restores` | assumption | A copy that landed off site can be restored. | **nothing yet** |
| `worker_spend_stops_at_a_hard_limit` | assumption | The digital worker cannot spend past a hard limit that its vendors enforce. | **nothing yet** |
| `evaluator_alerts_on_time` | assumption | While a pool VM is silent and the VM that runs the evaluator is up, the report store answers, the evaluator runs its checks on schedule, and its alert channel accepts the message at the first try. | **nothing yet** |
| `watchdog_alerts_on_time` | assumption | While the VM that runs the evaluator is down, the watchdog outside the house runs its checks on schedule, and its alert channel accepts the message at the first try. | **nothing yet** |
| `alert_chats_are_separate` | assumption | The evaluator delivers through the chat app, not one shared webhook, and the production, non-production and report chats are three different chats. | **nothing yet** |
| `gh_prod_env_requires_owner_on_main` | assumption | The production environment deploys main only, and main asks for the code owner's review. | read true on 2026-12-26 |
| `ruleset_requires_codeowner` | assumption | Where a changed file names a code owner, main takes the pull request only with that owner's review. | read true on 2026-12-26 |
| `gh_ruleset_requires_ci_and_iac_gate` | assumption | Main takes a pull request only when the checks ci and iac_gate pass. | read true on 2026-12-26 |
| `cold_loss` | rule | If the machine is destroyed, the data lost is at most the stale-backup alert time plus one backup interval plus the time a backup takes to land. | the owner's approval |
| `locked_copy` | rule | With the lock on, no machine credential can remove a cold copy before its retention ends. | the owner's approval |
| `cold_restore` | rule | Coming back from the cold copy takes at most 48 hours until the rebuild starts plus 24 hours to rebuild and load, if the landed copy restores. | the owner's approval |
| `silent_failure_loss` | rule | With a stale copy alerted and replaced, the data lost is at most the alert time plus 19 hours to replace it plus the time a backup takes to land, if the landed copy restores. | the owner's approval |
| `health_report_gap` | rule | While a pool VM stays up, with a read that hangs cut off so that the report still leaves, and a run that is over before the next is due, two successive sends are at most the period, the timer's starting slack and the longest run apart. A report lost on the way is a missing report. | the owner's approval |
| `silent_server_alert_delay` | rule | While the VM that runs the evaluator is up, a pool VM other than the sandbox that stops reporting is alerted at most the stale-report line plus the evaluator's checks before it sends after its last report. | the owner's approval |
| `silent_monitor_alert_delay` | rule | When the VM that runs the evaluator stops, the watchdog outside the house alerts at most one report gap, the stale-heartbeat line and one watchdog interval after that VM's last report. | the owner's approval |
| `every_hot_copy_lands` | assumption | Every scheduled hot copy completes. | **nothing yet** |
| `hot_loss` | rule | Restoring from a hot copy loses at most one hot-copy interval. | **nothing yet** |
| `nonprod_loss` | rule | Non-production data lost is at most the stale-backup alert time plus one backup interval plus the time a backup takes to land. | **nothing yet** |

Sources that nothing stands on yet: 13.

## Claims that follow from a source that nothing checks

Claims that are derived, or would be when approved: 25. Those that follow only if a source that nothing checks is true: 4. The board calls them derived all the same.

| Claim | Sources under it that nothing checks |
|---|---|
| `R-021.machine-lost-loss` | `landed_cold_copy_restores`, `stale_cold_copy_replaced_within_19h` |
| `R-021.cold-kept` | `worm_lock_enabled` |
| `R-021.machine-lost-restore` | `cold_rebuild_within_24h`, `landed_cold_copy_restores`, `replacement_machine_within_48h` |
| `R-023.worker-spend-capped` | `worker_spend_stops_at_a_hard_limit` |
