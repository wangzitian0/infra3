# Stack `00-foundation`

Creates the six pool VMs, 18 hypervisor firewall and anti-spoofing IP set resources, the `gateway00` Cloudflare Tunnel resource, two CI Access service tokens (`infra3-ci-staging` and `infra3-ci-production`), and four net-new foundation control-plane Cloudflare Access applications (`dokploy`, `dokploy-staging`, `bao`, and browser/CLI `ssh-bot`).

- Applied exclusively from the out-of-pool L2 operator workstation via `scripts/run_00_foundation.sh`, keeping L1/L2 foundation state out of CI runners.
- L4/L5 service and application Access applications (`signoz`, portals, and apps) belong in CI-managed `stacks/10-base` (`R-012`, `V-M2-05`) so foundation applies never touch active `infra2` subdomains.
- Each Access application separates human access (`decision = "allow"`, precedence `1`) from headless CI service-token access (`decision = "non_identity"` / Service Auth, precedence `2`).
- All machine addresses, CIDRs, CPU/RAM/disk allocations, service ports, and active east-west flows are read directly from `facts.yaml` and `names.json`; L1 rescue domains and records stay outside this stack.
- Machines with `keep: true` (`dokploy00`, `data00`, `prod00`) enforce PVE `protection = true` and `lifecycle { prevent_destroy = true; ignore_changes = [clone, initialization, startup] }`. Disposable machines (`gateway00`, `ubuntu100`, `ubuntu102`) set `keep: false` and `protection = false`. Both classes set `reboot_after_update = false`, and extra data disks declare deterministic `serial = "infra3-<name>"`.
- Internal VMs enforce `ipfilter-net0` (locked to their `vmbr1` IPv4). `gateway00` sets `ipfilter = false` at the VM options level so routed internal traffic passes `net0`, and enforces `ipfilter-net1` locked strictly to its outer `vmbr0` IPv4.
- The pool-scoped PVE API token omits root `Sys.Modify`, so `startup` is omitted from VM resources (all six VMs set `on_boot = true`).
- `scripts/run_00_foundation.sh plan-summary` prints only resource action counts and addresses (`Q39`); `apply` refuses unless `--confirm-approved-sha` matches `HEAD` on a clean tree.
- After applying `00-foundation` in Window 2, join `gateway00` to Tailscale with `tailscale up --advertise-tags=tag:gateway --advertise-routes=<vm_internal_cidr> --accept-dns=false --accept-routes=false` (using `networks.vm_internal.cidr` from `facts.yaml`) to avoid Split-DNS loops and enforce tag ACLs, and fast-pin `production.json` `.iac` to the merged `main` commit SHA before relying on `gateway00`'s 15-minute `infra3-ansible-pull.timer`.
