# Stack `10-base`

Registers Dokploy remote servers and manages public Cloudflare Tunnel ingress rules and DNS records derived from `facts.yaml` and `names.json`.

- Excludes manual L1 rescue hostnames and Access apps so CI credentials can never weaken rescue access.
- Applied by GitHub-hosted CI using Cloudflare Access service tokens.
