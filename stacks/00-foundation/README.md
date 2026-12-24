# Stack `00-foundation`

Creates PVE VMs, NICs, VM firewall rules (`ipfilter-net0` with explicit IPs from `facts.yaml`, skipped on `gateway00`), the `gateway00` Cloudflare Tunnel resource, and non-rescue Cloudflare Access applications.

- Applied from `ops00` only, isolating L1/L2 foundation state from CI runners.
- Machines with `keep: true` in `facts.yaml` (`dokploy00`, `data00`, `prod00`) must set `lifecycle { prevent_destroy = true; ignore_changes = [clone, initialization] }` and PVE `protection = true`. `ubuntu102` is disposable (`keep: false`).
- OpenTofu PVE token must be restricted to the `infra3` resource pool with `SDN.Use` and `VM.GuestAgent.Audit` (no host SSH, no root).
