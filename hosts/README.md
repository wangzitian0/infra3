# Host Configuration (`ansible-pull`)

Each machine runs `scripts/ansible_pull_run.sh` on a systemd timer and pulls only its own playbook (`hosts/<hostname>/playbook.yml`).

- Hosts with `follow: main` in `facts.yaml` (`ubuntu100`, `ubuntu102`, `runner00`) converge to `main`.
- All other hosts (`gateway00`, `dokploy00`, `data00`, `prod00`, `vps00`) converge to the commit recorded in `production.json` field `.hosts`.
- If `facts.yaml`, `production.json`, or the target ref cannot be read, the wrapper exits non-zero without mutating the host.
- `ubuntu102` is the primary remote development VM (`hosts/ubuntu102/playbook.yml`). Set `remove_temporary_tailscale: true` after moving it behind `gateway00` in M2-2.
