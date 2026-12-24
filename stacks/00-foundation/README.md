# Stack `00-foundation`

Creates the six pool VMs, hypervisor firewalls and anti-spoofing IP sets, the `gateway00` Cloudflare Tunnel resource, two CI Access service tokens (`infra3-ci-staging` and `infra3-ci-production`), and ten non-rescue Cloudflare Access applications.

- Applied exclusively from the out-of-pool L2 operator workstation via `scripts/run_00_foundation.sh`, keeping L1/L2 foundation state out of CI runners.
- All machine addresses, CIDRs, CPU/RAM/disk allocations, and active east-west flows are read directly from `facts.yaml` and `names.json`; L1 rescue domains and records stay outside this stack.
- Machines with `keep: true` (`dokploy00`, `data00`, `prod00`) enforce PVE `protection = true` and `lifecycle { prevent_destroy = true; ignore_changes = [clone, initialization, startup] }`. Disposable machines (`gateway00`, `ubuntu100`, `ubuntu102`) set `keep: false` and `protection = false`.
- Internal VMs enforce `ipfilter-net0` (locked to their `vmbr1` IPv4). `gateway00` sets `ipfilter = false` at the VM options level so routed internal traffic passes `net0`, and enforces `ipfilter-net1` locked strictly to its outer `vmbr0` IPv4.
- The pool-scoped PVE API token omits root `Sys.Modify`, so `startup` is omitted from VM resources (all six VMs set `on_boot = true`).
- `scripts/run_00_foundation.sh plan-summary` prints only resource action counts and addresses (`Q39`); `apply` refuses unless `--confirm-approved-sha` matches `HEAD` on a clean tree.
