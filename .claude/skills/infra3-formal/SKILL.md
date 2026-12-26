---
name: infra3-formal
description: Formal verification discipline, Z3 domain taxonomy, Stage 1 extractor/probe boundaries, and M1-M4 ratchet review workflow for infra3.
---

# infra3-formal: formal verification discipline and repository map

This skill fuses universal formal-verification practices (distilled from `tlaplus/AgentSkills`, `Beneficial-AI-Foundation/formal-verification-skills`, and `trailofbits/skills`) with the exact layout and ratchet rules of `infra3`. Read it before editing `lib/formal/`, `laws/`, or running an `M1 -> M4` review pass.

## 1. Universal formal verification discipline

1. **Separate constants, causal physics, and target properties.** Environment priors `c` carry no design choice. Causal axioms `y = f(x, c)` model objective state and failure propagation with **zero target thresholds** (`<= Target` never belongs in an axiom). Target specifications assert desired bounds `y <= Target` separately so changing a goal never forces rewriting physical laws.
2. **Reject tautologies and vacuous proofs.** Never pre-compute a policy inequality in Python and pass a boolean `ok` into Z3 ("prove A from A"), and never leave hypotheses unsatisfiable. Every specification requires a non-vacuous proof: an inhabited `SAT` witness, `UNSAT` logical entailment, and a concrete dual counterexample when a clause is omitted.
3. **Explicit trust-base accounting.** Separate proved facts from assumptions and partial proxies — a precondition checked on 3 of 4 paths is an assumption, not an invariant. Unproved assumptions and weak proxies never report `PASS`; shrink them monotonically in topological order.
4. **Declarative seam vs. imperative probe boundary.** Formalize declarative configs and resolved plans in Z3. Keep imperative scripts outside static source-text regex scraping; verify script behavior with `pytest` and black-box `show-policy` / `status` probes.
5. **Isolated per-gate adversarial blind review.** Auditing dozens of requirements in one context degrades into surface name-matching. Review one milestone gate (`3-5` items) per isolated read-only subagent pass, re-deriving semantics from source before locking any ratchet.

## 2. `infra3` mapping (3 orthogonal dimensions)

### Dimension 1 — Objects and directory boundaries

| Role | Path(s) | Lock | Contract |
|---|---|---|---|
| Verification engine | `lib/engine/`, `laws/ratchet.yaml` | `CODEOWNERS` | Stage 0 `hygiene.py`, AST literal anti-cheat (`detect_untracked_ir_literals`), Z3 prover/verifier/plan gate (`COVERED_PLAN_STACKS`), L1 derivations (`derivation.py`, `priors.py`), monotonic 4-ratchet lock. |
| 1. Priors (`c`) | `laws/priors.yaml` | `CODEOWNERS` | External vendor caps, outage rates, and measured baselines with primary sources. |
| 2. Causal axioms (`y = f(x, c)`) | `lib/formal/axioms.py`, `lib/formal/world.py` | Open | Objective physics (`axioms.py`) and Z3 graph `TransitiveClosure` (`world.py`); **no target thresholds**. Keep `release_train_axioms` registered first (`AXIOMS[0]`) for deterministic `Requirements.md` counterexamples. |
| 3. Laws & specs (`y <= Target`) | `laws/confirmed.yaml`, `lib/formal/proposals.yaml`, `lib/formal/specs/*.py` | `confirmed.yaml` locked | Target bounds and fault-survival theorems `F-R*`; clause digests are SHA-256 pinned in `laws/ratchet.yaml`. `proposals.yaml` holds non-blocking future candidates. |
| 4. Modules | `laws/modules.yaml`, `lib/formal/modules_ir.py` | `modules.yaml` locked | 11-stratum `MOD-01..08` file-ownership partition and downward fault-immunity poset (`unit_run_dep`, `unit_converge_dep`, `unit_can_damage`). |
| 5. Milestones | `laws/milestones.yaml` | `CODEOWNERS` | `M1 -> M4` (`V-M*`) topological delivery DAG governing `ratcheted_gates`. |
| Stage 1 sensors | `lib/formal/ir.py`, `lib/formal/plan_verify.py`, `lib/formal/extractors/*.py`, `lib/formal/probes/*.py` | Open | Pure declarative AST/plan binding (`< 600` lines/file, zero policy inequalities, no new `.sh`/`.py` regex scraping). `probes/` wraps SHA-256-cached black-box `show-policy` / `status` and sandbox behavioral probes (retiring legacy script checks like `release_train.py` `RESET_SLA_SECONDS`). |

Note: `lib/formal/domains/` is an empty compatibility package imported by locked `lib/engine/registry.py`. Every file under `.agents/` and `.claude/` must match an `owned_paths` prefix in `laws/modules.yaml` (e.g., `MOD-01` for `infra3-formal/` and `infra3-promote/`, `MOD-02` for `remote-dev/`).

### Dimension 2 — Evidence and verdict states

| Level | State | Meaning |
|---|---|---|
| Input binding | `EXTRACTED` | Parsed directly from declarative repo files or resolved `tofu show -json` plan JSON. |
| Input binding | `LIVE` | Dated API reading in `laws/live_facts.json`; **auto-degrades to `ASSUMED` after 30 days**. |
| Input binding | `ASSUMED` (subset `PROXY`) | Unverified assumption (`ir.assume`) or weaker surface check (`ir.proxy`, never masked by `LIVE`). |
| `(Law, Gate)` verdict | `PASS` | Z3 `UNSAT` entailment from `EXTRACTED`/`LIVE` inputs only, zero assumptions or undecided clauses. |
| `(Law, Gate)` verdict | `ASSUMED` | Transitional yellow: depends on assumed/proxy inputs or an allowlisted entry in `undecided_clauses`; never reported as `PASS`. |
| `(Law, Gate)` verdict | `PENDING` / `FAIL` | `PENDING` is allowed only for unratcheted future artifacts; any violation, unallowlisted undecided clause, or ratcheted gap reports `FAIL` and blocks CI. |

### Dimension 3 — Provenance basis tags (4 tags)

- `external`: primary vendor or standards documentation (for priors).
- `measured`: benchmark, drill, or runtime measurement (for empirical baselines).
- `derived`: mathematical or causal derivation (for axioms and derived thresholds).
- `mandate`: explicit owner trade-off decision (required for every choice in laws/specs; an external link or whole-PR approval never substitutes for `mandate`).

## 3. `M1 -> M4` four-ratchet review flywheel

Work strictly in `exec_after` milestone order (`M1 -> M2 -> M3 -> M4`), one `V-M*` gate (`3-5` cards) per pass:

1. **Blind-review semantics.** Dispatch an isolated read-only subagent to re-derive natural-language intent vs. Z3 formula from source and tag each item `external`, `measured`, `derived`, or `mandate`. Surface ambiguities to the owner before changing ratified intent.
2. **Eliminate yellow states honestly.** Replace `ASSUMED` / `PROXY` / `UNDECIDED` bindings with real declarative `EXTRACTED` sensors or dated `LIVE` readings (`scripts/probe_live_facts.py`), plus a negative test that fails when the config is deliberately broken.
3. **Tighten `laws/ratchet.yaml` monotonically.** Pin clause digests in `pinned_clauses`, lower `max_assumed_facts`, remove cleared entries from `undecided_clauses`, and append the verified `V-M*` gate to `ratcheted_gates`. Never weaken a law, delete a test, or edit `ratchet.yaml` to turn red checks green.
4. **Verify and sync before opening a PR.** Run from the repo (or worktree with `PYTHONPATH="$PWD"`):

```bash
python3 -m lib.engine.hygiene --sync-skills
python3 -m lib.engine render-wiki
ruff check .
python3 -m lib.engine.hygiene
python3 -m lib.names --check
python3 -m lib.engine check
python3 -m lib.engine --check-wiki
bash -n scripts/*.sh
pytest -q
```
