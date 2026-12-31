# Infra3 AI Agent Rules

> **Authority boundary:** This repository owns its own `AGENTS.md` directly. Keep only decision invariants here; load procedures on demand from the linked files below.

## Production reservation

The single definition of the production reservation. Other tiers, skills and gates point here.

- **Only a production change returns to the owner.** A production change alters what production runs or stores (deploy, promote or apply to production; production secret write; manual production data write or deletion; production DNS, route or host change; unrecallable release; or scheduled unapproved production code). Each Repo tier names its production paths. A path can be a merge or a release-checkout pull.
- **Test-account use of the To Do app is not a production change:** registering a test account on `canary`, and creating, changing, uploading or deleting only what that account made. It covers no other application, account or data, and release hooks against production stay read-only.
- **Approval:** the owner approves the exact commit SHA or release tag of each production change, and is present when it runs. A "deploy" reply covers only the release that it names. Immediately before a production dispatch, get a live reply from the owner.
- **Self-guard:** an edit that removes, narrows or redefines the production reservation needs the owner's approval of its head SHA. This includes an edit that makes fewer production runs wait for the owner (deploy-path approval check, production job classification, or production environment settings). It also covers removing or weakening a pin of this section, its pin test, or the required check that runs the test.
- **Everything else is the agent's:** in any repository the owner owns, every non-production change, staging and canary deploy, release tag, rule text, skill, gate/release code, and required-check edit. Before merging gate or release code, an independent read-only reviewer inspects the head SHA and states whether the gate gets stricter, equal or looser. A looser edit in the self-guard follows the self-guard.
- **Every other hold is a defect:** a rule, skill, label or gate holding non-production work for the owner is a defect. Do the work, then fix the hold.

## Production paths of this repository

1. Merging or modifying `production.json` to promote application digests and the single `iac` commit (compose, shared modules, and host OS config) to production machines (`gateway00`, `dokploy00`, `data00`, `prod00`, `vps00`). Merging `production.json` to `main` is the sole human approval and triggers both `iac.yml` `jobs.production` auto-apply (it verifies the release train first and records `applied/train-X.Y.Z` after) and host `ansible-pull` timers.
2. Running `tofu apply` in `stacks/00-foundation/` against production PVE or Cloudflare Access state, or making manual changes to the L1 production host.
3. Changes to `.github/CODEOWNERS`, `.github/actions/`, `.github/workflows/`, `stacks/00-foundation/`, `scripts/ansible_pull_run.sh`, `pyproject.toml`, and the locked legislative/engine trust root (`formal/__init__.py`, `formal/engine/`, `formal/intent/`, `formal/pinned/`, `lib/__init__.py`, `lib/hygiene.py`, `lib/pinned/`), protected by 14-path `CODEOWNERS` review and GitHub `production` environment branch policy (`main`).

All non-production changes (feature and scaffolding code, `facts.yaml`, unlocked domain model/extractors under `formal/model/`, `lib/` outside `lib/__init__.py`, `lib/hygiene.py` and `lib/pinned/`, `services/`, and `modules/` on `main` while `production.json` pins production separately, staging deployments, tests, docs, skills, and non-locked CI/check adjustments after an independent read-only head-SHA direction audit) belong to the agent and merge autonomously via `ws-pr-gate`.

## Architecture and SSOT invariants

1. **One editable inventory (`facts.yaml`):** `facts.yaml` is the only human-edited source for machines, addresses, environments, shared services, apps, and firewall flows. `names.json` is derived strictly by `python3 -m lib.names --generate`; never hand-edit `names.json`.
2. **Six-layer downward dependencies:** `L5 Apps -> L4 Shared -> L3 Deploy -> L2 VM/Net -> L1 Host/Rescue -> L0 Accounts`. Cross-VM traffic uses `*.in.<domain>`, never hardcoded IPs or container names.
3. **Environment isolation (`Q9`):** `preview` (ephemeral blank-store release-train stage on `ubuntu100`), `staging`, and `production` keep independent databases, object stores, schedulers, and secret paths. `ubuntu100` (non-prod) and `ubuntu102` (remote dev) cannot reach `prod00` or prod object storage (`data00:9000`).
4. **Public-repo security (`Q39`):** This repository is public (Apache-2.0). Never commit secrets, `.tfstate`, private emails, VPS public IPs, local paths, or L1 rescue domains and procedures. PR `tofu plan` comments show resource counts and names only.
5. **Public-repo CI locks (`R-007`, `R-017`):** In-home `runner00` is retired. CI and deployments run on GitHub-hosted runners using Cloudflare Access service tokens, with collaborator-only PRs, fork workflow approval, `production` environment locked to `main` (single-approval Merge-to-Apply on `production.json` PRs with sanitized `tfcmt` sticky plan comments via `production-plan`), and 14-path `.github/CODEOWNERS`.
6. **Digital-worker sandbox (`ubuntu102`):** never place the agent-vault token, or any credential that reaches production, on `ubuntu102`; never enable SSH `ForwardAgent` to it. `ubuntu102` runs as a disposable `bot_os` sandbox (`keep: false`, `follow: main`, `6 GB` RAM + `4 GB` Swap, `40 GiB` disk) isolated from `prod00`, `data00:9000`, and `dokploy00:8200`.
7. **Manual L0/L1 operation persistence:** Persist every manual host, BIOS, router, rescue-surface, or drill operation outside IaC to the private Google Drive L0/L1 field operations log (`$GDRIVE_OPS_LOG_DOC`) with timestamp, change summary, and verification output; keep secret values and rescue domains/procedures exclusively in 1Password.
8. **English-primary repository text:** Regardless of the language used in conversation with the owner (for example, discussing or confirming requirements in Chinese), write and translate every text file, law clause, code comment, docstring, commit message, issue, and pull request in this repository in English. `lib/hygiene.py` (via `python3 -I lib/hygiene.py`) enforces a per-file CJK character cap of `<= 5%` so occasional display characters are tolerated while bulk non-English text is rejected.
9. **Locked engine over open domain model:** `formal/engine/`, `formal/intent/` and `formal/pinned/` form the owner-locked judge and legislative trust root, while `formal/model/` holds unlocked Stage 1 declarative `extractors/` (pure binding, zero policy inequalities, no new script regexes), black-box `probes/`, `World`/causal `axioms.py` (objective `y = f(x, c)`, zero target thresholds), target Z3 `specs/` (trade-offs require owner `mandate`), and `proposals.yaml`. Every Z3 clause digest is SHA-256 pinned in `formal/pinned/ratchet/`, clauses pass only when proved by logical entailment (`formal.engine ledger` gives each one a state, and `formal.engine ratchet` fails a change that moves one down), assumed/proxy facts never report `PASS`, and dated 30-day live readings live in `formal/pinned/live_facts.json`. Imperative scripts stay outside static formal parsing and are verified by `shellcheck`, behavioral `pytest`, and runtime probes.
10. **The formal system proves designs, in four layers:** read [`formal/intent/GOAL.md`](formal/intent/GOAL.md) before any change under `formal/`. The engine (`formal/engine/graph.py`) changes rarely, the mechanism (`formal/intent/kinds.yaml` and that file) sometimes, the proof content (approved lines in `formal/intent/blueprint/`, proposed lines in `formal/model/proposed/`, design values, one file for each requirement) and the code all the time. The code follows the design values (`tests/test_design_values*.py`); the formal side reads no code to decide a verdict. Item 9 describes the older model: it still runs and is not to be extended.

## Merge gate

- Every PR must pass the `ci` check on the current `head SHA` (`ruff check .`, `python3 -I lib/hygiene.py`, `python3 -m lib.names --check`, `python -I formal/engine/graph.py --check`, single-pass `python3 -m formal.engine check --check-wiki --ratchet-base ...`, `bash -n scripts/*.sh`, `shellcheck`, `ansible-playbook --syntax-check`, and full `pytest` balanced across two parallel shards on every pull request and `main` push: `fast` ignores `tests/test_design_mutations.py` and `tests/test_verify.py`, while `proof` runs those two files).
- Resolve review findings weighted by literal `severity: <level>` tags (`>= 1.0` blocks merge; use `ws-pr-gate --merge`).
- Gate, workflow, and rule edits require an independent read-only audit of the head SHA stating whether the gate is `stricter`, `equal`, or `looser`. Outside `Production reservation` (`Self-guard`) and ratified `formal/intent/confirmed.yaml` contracts, retiring wrong-layer static text checks is an intentional non-blocking convergence when contract coverage holds.

## Load on demand

| Task | Read |
|---|---|
| Repository overview and local checks | [`README.md`](README.md) |
| Manual non-rescue setup and rebuild procedures | [`RUNBOOK.md`](RUNBOOK.md) |
| Inventory source of truth | [`facts.yaml`](facts.yaml) |
| Production version pin file | [`production.json`](production.json) |
| Remote development bootstrap and SSH setup | [`.agents/skills/remote-dev/SKILL.md`](.agents/skills/remote-dev/SKILL.md) |
| Promotion of compose, hosts, and app digests | [`.agents/skills/infra3-promote/SKILL.md`](.agents/skills/infra3-promote/SKILL.md) |
| The proof graph, one turn of the flywheel, and the older formal model | [`.agents/skills/infra3-formal/SKILL.md`](.agents/skills/infra3-formal/SKILL.md) |
| OpenTofu stacks and R2 backend template | [`stacks/README.md`](stacks/README.md) |
| Shared Dokploy compose module contract | [`modules/stack/README.md`](modules/stack/README.md) |
| Service compose directory layout | [`services/README.md`](services/README.md) |
| Host `ansible-pull` layout and version pinning | [`hosts/README.md`](hosts/README.md) |
| Ratified legislative laws and proposal inbox | [`formal/intent/confirmed.yaml`](formal/intent/confirmed.yaml), [`formal/model/proposals.yaml`](formal/model/proposals.yaml) |
| Architectural module contracts and milestone DAG | [`formal/pinned/modules.yaml`](formal/pinned/modules.yaml), [`formal/intent/milestones.yaml`](formal/intent/milestones.yaml) |
| Generated proof board, and what checks its sources | [`docs/wiki/Proof.md`](docs/wiki/Proof.md) and `docs/wiki/proof/`; `python3 -I formal/model/grounding.py` prints what checks the sources |
| Generated requirements matrix of the older model | [`docs/wiki/Requirements.md`](docs/wiki/Requirements.md) and `docs/wiki/requirements/` |
