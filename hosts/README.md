# Host Configuration (`ansible-pull`)

Each machine runs `scripts/ansible_pull_run.sh` on a systemd timer and pulls only its own playbook (`hosts/<hostname>/playbook.yml`).

- Hosts with `follow: main` in `facts.yaml` (`ubuntu100`, `ubuntu102`) converge to `main`.
- All other hosts (`gateway00`, `dokploy00`, `data00`, `prod00`, `vps00`) converge to the single commit recorded in `production.json` field `.iac`.
- If `facts.yaml`, `production.json`, or the target ref cannot be read, the wrapper exits non-zero without mutating the host.
- `ubuntu102` is a disposable `bot_os` sandbox (`keep: false`) in Design v2.1; read [`RUNBOOK.md`](../RUNBOOK.md) section 2 before creating it.
