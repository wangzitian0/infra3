# Stack `20-platform`

Deploys shared L4 services (`otlp` / SigNoz and `analytics` / OpenPanel) on `data00` using [`modules/stack`](../../modules/stack/README.md).

- Because shared services have no staging instance, schedule version bumps during low-traffic windows.
- Keep SigNoz log and trace retention at 15 days to bound disk usage and SSD wear.
