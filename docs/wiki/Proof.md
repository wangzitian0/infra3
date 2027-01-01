# Proof board

Written by `python -I formal/engine/graph.py --write`. Do not edit. Each requirement has its own page, with its lines and their verdicts. What the states mean: `formal/intent/GOAL.md`. The totals, and what checks the sources, are in the summary of the [latest run on main](../../../../actions/workflows/ci.yml?query=branch%3Amain).

Approving every proposal would make these fight: MOD-08.warehouse-destinations, R-026.warehouse-off-r2, every_scheduled_backup_succeeds, warehouse_destinations_rule.

## Requirements, by the step they are due at

### `V-M1-01` Bare-metal host, dual rescue doors, and out-of-pool ops00 baseline

- [R-001](proof/R-001.md) Separation of Powers and Anti-Self-Lockout Sovereignty · **open** 0 of 9 parts derived; not approved as stated in full · if the proposals pass: **open** 10 of 11 parts derived; not approved as stated in full · lines waiting for the owner: 30

- [R-004](proof/R-004.md) Dual Outbound Rescue Channels and Local Fail-Closed Auth · **open** 0 of 5 parts derived; not approved as stated in full · if the proposals pass: **open** 5 of 5 parts derived; not approved as stated in full · lines waiting for the owner: 6

- [R-008](proof/R-008.md) Zero-Client Browser Rescue, Mobile Terminal, and VPN-Free Corporate Access · **open** 0 of 4 parts derived; not approved as stated in full · if the proposals pass: **open** 4 of 4 parts derived; not approved as stated in full · lines waiting for the owner: 9

- [R-010](proof/R-010.md) Zero Inbound WAN Exposure and No Public IPv6 RA · **open** 0 of 1 parts derived; not approved as stated in full · if the proposals pass: **open** 1 of 1 parts derived; not approved as stated in full · lines waiting for the owner: 2

- [R-012](proof/R-012.md) Single Source of Truth, Private Internal DNS, and Naming · **open** 1 of 5 parts derived; not approved as stated in full · if the proposals pass: **open** 3 of 5 parts derived; not approved as stated in full · lines waiting for the owner: 7

- [R-017](proof/R-017.md) Public-Repository Anti-Poisoning, Hygiene, and Engine Trust Root · **open** 6 of 13 parts derived; not approved as stated in full · if the proposals pass: **open** 10 of 13 parts derived; not approved as stated in full · lines waiting for the owner: 7

- [R-018](proof/R-018.md) Single Production Pointer, Tagging, and Zero Production Touch on Merge to main · **open** 1 of 6 parts derived; not approved as stated in full · if the proposals pass: **open** 6 of 7 parts derived; not approved as stated in full · lines waiting for the owner: 12

### `V-M2-01` Pool bridge, template, state buckets, and inventory governance

- [R-005](proof/R-005.md) Rescue Base Excluded from IaC and Manual Auto-Rollback Lock · **open** 0 of 5 parts derived; not approved as stated in full · if the proposals pass: **open** 2 of 5 parts derived; not approved as stated in full · lines waiting for the owner: 3

- [R-011](proof/R-011.md) Cross-Subnet, Cross-Role, and Credential Isolation · **open** 0 of 5 parts derived; not approved as stated in full · if the proposals pass: **open** 6 of 6 parts derived; not approved as stated in full · lines waiting for the owner: 11

- [R-026](proof/R-026.md) Capacity, Storage Classes, and Reversible Cutover · **open** 0 of 4 parts derived; not approved as stated in full · lines waiting for the owner: 9

### `V-M2-02` Foundation pool VMs, gateway00 firewall, and bot_os golden snapshot

- [R-024](proof/R-024.md) Zero-Intrusion Internal VM Expansion and Single-Layer Control · **open** 2 of 2 parts derived; not approved as stated in full

### `V-M2-03` dokploy00 OpenBao auto-unseal retries and Swarm address

- [R-013](proof/R-013.md) Four-Vault Secret SSOT and tmpfs Injection · **open** 3 of 13 parts derived; not approved as stated in full · if the proposals pass: **open** 8 of 13 parts derived; not approved as stated in full · lines waiting for the owner: 17

### `V-M2-07` Three-environment serial release train and module contract closure

- [R-015](proof/R-015.md) App SDK Environment Contract Compatibility and Legacy Auth Retirement · **open** 6 of 17 parts derived; not approved as stated in full · if the proposals pass: **open** 14 of 17 parts derived; not approved as stated in full · lines waiting for the owner: 32

- [R-020](proof/R-020.md) Declarative Release Train, Same-Digest Promotion, and Read-Only Production Hooks · **open** 5 of 8 parts derived; not approved as stated in full · if the proposals pass: **open** 7 of 8 parts derived; not approved as stated in full · lines waiting for the owner: 5

### `V-M2-08` Immutable backup lock target and bot externalized reversion drill

- [R-002](proof/R-002.md) Full-Plane Rapid Reversion SLA · **open** 0 of 4 parts derived; not approved as stated in full · if the proposals pass: **open** 4 of 4 parts derived; not approved as stated in full · lines waiting for the owner: 2

### `V-M2-09` Single-page status summary, out-of-band watchdog, and runtime breakers

- [R-003](proof/R-003.md) Downtime Budget, Empirical Priors, and Anti-Overengineering Floor · **open** 4 of 5 parts derived; not approved as stated in full · if the proposals pass: **open** 5 of 5 parts derived; not approved as stated in full · lines waiting for the owner: 2

- [R-022](proof/R-022.md) Single-Page Status Summary, Topological Monitoring, and Anti-Silent-Failure Heartbeat Chain · **open** 17 of 18 parts derived; not approved as stated in full · if the proposals pass: **open** 19 of 19 parts derived; not approved as stated in full · lines waiting for the owner: 7

- [R-023](proof/R-023.md) Storage Watermarks, Host Runtime Liveness, and Upstream Spend Caps · **open** 2 of 5 parts derived; not approved as stated in full · if the proposals pass: **open** 5 of 5 parts derived; not approved as stated in full · lines waiting for the owner: 5

### `V-M2-10` Cold-boot drills, three-plane rebuild, and agent-run To Do routine: barrier for M3

- [R-016](proof/R-016.md) Zero-State Rebuild and Downward Fault Immunity · **open** 2 of 13 parts derived; not approved as stated in full · if the proposals pass: **open** 11 of 13 parts derived; not approved as stated in full · lines waiting for the owner: 13

- [R-019](proof/R-019.md) Unattended Cold-Boot Self-Healing · **open** 0 of 1 parts derived; not approved as stated in full

### `V-M3-03` Dedicated production RustFS storage and offsite backups

- [R-021](proof/R-021.md) Deletion Protection, Dedicated Storage, and Immutable WORM Backups · **open** 0 of 20 parts derived; not approved as stated in full · if the proposals pass: **open** 20 of 22 parts derived; not approved as stated in full · lines waiting for the owner: 29

### `V-M3-06` Old VPS stopped and 7-day home autonomy soak

- [R-009](proof/R-009.md) Single-Center Home Autonomy and Decoupled External VPS · **open** 0 of 1 parts derived; not approved as stated in full · if the proposals pass: **open** 1 of 1 parts derived; not approved as stated in full

### `V-M3-07` Dual restore drills and glue-to-compose ceiling before VPS wipe

- [R-025](proof/R-025.md) Control-Plane Custom Glue Ceiling and Open-Source Reuse · **open** 2 of 2 parts derived; not approved as stated in full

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
