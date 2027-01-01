# Approved lines, one file for each requirement

The approved nodes of the proof graph. A line is here because the owner approved it. Agents
propose lines in `formal/model/proposed/`, in this same format, and the owner's approval of a pull
request moves a line here unchanged. The kinds are in `formal/intent/kinds.yaml`.

`R-xxx.yaml` holds `nodes`, and may hold `complete` and `unstated` for `R-xxx` only. A line that
two requirements stand on is in one file of the two.

```yaml
nodes:
  <id>:
    kind: assumption | rule | promise | claim
    says: one plain sentence
    formula: comparisons, + - * /, and, or, not, implies(a, b)   # an assumption has none
    module: MOD-xx    # a promise: the module that makes it
    of: R-xxx         # a claim: the requirement it is a sentence of
    not_yet: why      # it is known not to hold yet; without this, a gap fails the check
```

## Shared names

Two lines constrain each other only when they use the same name. Before you write a new name,
look for one of these.

| Quantity or relation | Names |
|---|---|
| Data lost, hours, by what survived | `plane_alive_`, `rescue_only_`, `machine_lost_`, `staging_`, `broken_hot_`, `broken_cold_` + `hours_of_data_lost` |
| Hours to restore | the same beginnings + `hours_to_restore` |
| Copy schedule | `hot_copy_period_hours`, `hot_copy_max_run_hours`, `code_prod_backup_period_hours`, `code_prod_backup_max_run_hours` |
| Alert delay on silence, seconds | `server_silence_to_alert_sec`, `monitor_silence_to_alert_sec`; one rule, `silent_machine_alert_delay` |
| Minutes until an unconfirmed change reverts | `minutes_until_an_unconfirmed_change_reverts` |
| Who reaches what | `connections_from_<who>_into_<what>`, a count |
| Who can change a lock or a stored copy | `locks_<who>_can_change`, `stored_copies_<who>_can_delete_or_change`, counts |
| Secrets | `secrets_without_exactly_one_source`, `<plane>_plane_run_time_reads_outside_<its store>`, counts: one source for each secret, one designated store for each plane, named in the name |

A line that a proof needs and that no sentence of the owner's states is proposed in
`formal/model/proposed/`, with a `source`.
