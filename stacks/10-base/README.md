# Stack `10-base`

Holds everything infra3 has at Cloudflare: the `gateway00` tunnel with its ingress rules, DNS records, Access applications and service tokens, and the watchdog, derived from `facts.yaml` and `names.json`. [`nodes/`](nodes/) registers the Dokploy remote servers.

- Excludes manual L1 rescue hostnames and Access apps so CI credentials can never weaken rescue access.
- Each Access application separates human access (`decision = "allow"`, precedence `1`) from headless CI service-token access (`decision = "non_identity"` / Service Auth, precedence `2`).
- Applied by `iac.yml`. `cloudflare-plan` plans with the read-only key of the environment `production-plan` and compares the plan with the release PR. Only when it changes something does `cloudflare-apply` ask the owner for a second approval, in the environment `production-cloudflare`, which alone holds the key that can write. Both refuse when that environment does not exist, has a reviewer other than the owner, or takes another branch than `main`.
