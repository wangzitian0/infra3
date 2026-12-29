---
name: infra3-formal
description: Formal verification discipline, Z3 domain taxonomy, Stage 1 extractor/probe boundaries, and M1-M4 ratchet review workflow for infra3.
---

# infra3-formal: formal verification discipline and repository map

This skill fuses universal formal-verification practices (distilled from `tlaplus/AgentSkills`, `Beneficial-AI-Foundation/formal-verification-skills`, and `trailofbits/skills`) with the exact layout and ratchet rules of `infra3`. Read it before editing `formal/`, or running an `M1 -> M4` review pass.

## 1. Universal formal verification discipline

1. **Separate constants, causal physics, and target properties.** Environment priors `c` carry no design choice. Causal axioms `y = f(x, c)` model objective state and failure propagation with **zero target thresholds** (`<= Target` never belongs in an axiom). Target specifications assert desired bounds `y <= Target` separately so changing a goal never forces rewriting physical laws.
2. **Reject tautologies and vacuous proofs.** Never pre-compute a policy inequality in Python and pass a boolean `ok` into Z3 ("prove A from A"), and never leave hypotheses unsatisfiable. Every specification requires a non-vacuous proof: an inhabited `SAT` witness, `UNSAT` logical entailment, and a concrete dual counterexample when a clause is omitted.
3. **Explicit trust-base accounting.** Separate proved facts from assumptions and partial proxies — a precondition checked on 3 of 4 paths is an assumption, not an invariant. Unproved assumptions and weak proxies never report `PASS`; shrink them monotonically in topological order.
4. **Declarative seam vs. imperative probe boundary.** Formalize declarative configs and resolved plans in Z3. Keep imperative scripts outside static source-text regex scraping; verify script behavior with `pytest` and black-box `show-policy` / `status` probes.
5. **Isolated per-gate adversarial blind review.** Auditing dozens of requirements in one context degrades into surface name-matching. Review one milestone gate (`3-5` items) per isolated read-only subagent pass, re-deriving semantics from source before pinning any clause.

## 2. `infra3` mapping (3 orthogonal dimensions)

### Dimension 1 — Objects and directory boundaries

| Role | Path(s) | Lock | Contract |
|---|---|---|---|
| Verification engine | `formal/engine/`, `formal/__init__.py`, `lib/__init__.py`, `formal/pinned/ratchet.yaml` | `CODEOWNERS` | • `formal.engine.hygiene`: Stage 0 `gitleaks`, IP/CJK `<= 5%`, `yamllint`/`actionlint`/`zizmor`, playbooks (does **not** run AST anti-cheat or the harness-symlink check).<br>• `formal.engine check`: `registry.py:detect_untracked_ir_literals` (blocks hardcoded `b["k"] = True`), `prove.py` (`prove_laws` non-redundancy + `prove_non_vacuous`), `verify.py` (`pinned_clauses`, one state per clause), **`R-012` harness-link check** (`validate_harness_links`: `.claude/skills` and `CLAUDE.md` must be symlinks to `.agents/skills` and `AGENTS.md`), and **`R-016` `modules.yaml` partition**.<br>• `formal.engine verify-plan`: per-stack `tofu show -json` plan gate over `COVERED_PLAN_STACKS` (checks mapped gates directly).<br>• `formal.engine --check-wiki`: `Requirements.md` parity (incl. `AXIOMS[0]` counterexamples & `owned_paths`).<br>• `formal.engine ledger`: one state per clause as JSON.<br>• `formal.engine ratchet [--base <ref>]`: fails when an obligation of the base commit fell back or disappeared; the base ledger comes from the base commit's own engine, A new assumed literal fails too, and so does a formula that no longer stands for a sentence. Only an entry in `formal/intent/waivers.yaml` excuses an id, and only to the state it names. An open clause may not turn assumed by resting on an existing assumption, a broken one may not turn not built or cannot tell, and `check` fails a clause that the axioms prove alone unless `ratchet.yaml` `true_by_model` lists it. A clause that no fact decides has to be listed in `ratchet.yaml` `undecided_clauses`, and taking it off once it reads decided is an owner edit, so that an axiom alone cannot close it. `ci` compares with the previous tip of the branch and with the commit that `production.json` pins. |
| 1. Priors (`c`) | `formal/pinned/priors.yaml` | `CODEOWNERS` | External vendor caps, outage rates, and measured baselines with primary sources. |
| 2. Causal axioms (`y = f(x, c)`) | `formal/model/axioms.py`, `formal/model/world.py` | Open | Objective physics (`axioms.py`) and Z3 graph `TransitiveClosure` (`world.py`); **no target thresholds**. Keep `release_train_axioms` first (`AXIOMS[0]`) for deterministic `Requirements.md` counterexamples. A threshold (`<= Target`) slipped into `axioms.py` is **not** caught by `pinned_clauses` (and `prove_laws` / `prove_non_vacuous` check whole-law redundancy, so single-clause leaks in multi-clause laws are not caught automatically) — reject in blind review. |
| 3. Laws & specs (`y <= Target`) | `formal/intent/confirmed.yaml`, `formal/model/proposals.yaml`, `formal/model/specs/*.py` | `CODEOWNERS` (`formal/intent/`, `formal/pinned/`) | 3-way split: `confirmed.yaml` (or unlocked `proposals.yaml`) holds natural-language clauses & `params:`; `specs/*.py` holds Z3 `(gate, tag, expr)` predicates & `F-*` theorems; `formal/pinned/ratchet.yaml` `pinned_clauses` SHA-256-pins each `(gate, expr)` pair. Proposal fork: **text-only** drafts in `proposals.yaml` (`predicate` omitted) stay unlocked and non-blocking, whereas registering `@register_spec` for a `Proposal` (e.g. `R-027..R-030`) triggers `clause_pins()` over all `SPECS` and requires locked `formal/pinned/ratchet.yaml` (+ `formal/intent/milestones.yaml` for new `V-M4-*` gates). |
| Requirement links | `formal/model/requirement_links.yaml` | Open | Each sentence of an active law names the clauses that stand for it, keyed by the digest of the sentence. A reworded sentence loses its link: read it again, then write the new digest. A clause that no sentence states goes under `unstated` with a note. `missing` names the part that no formula states; such a sentence is never proved. |
| Stories | `formal/intent/stories.yaml` | `CODEOWNERS` | Concrete situations with a `pass` or `reject` verdict that the formulas of one sentence must reproduce. Draft 2-3 per sentence without `judged_on`; only the owner's verdict sets it. `given` names World symbols that the axioms do not derive. A judged entry also names `judged_clauses` and, if the link has one, `judged_missing`; a changed link puts it back to assumed. A sentence is confirmed only when all its stories are judged. |
| Assumption registry | `formal/pinned/assumptions.yaml` | `CODEOWNERS` | Every `ir.assume()` symbol is declared with how it ends (`api_read`, `host_probe`, `drill`, `inspection`, `repository`, `decision`) and its issue. An undeclared one fails `check`. Only a `repository` one may stop being assumed by an extractor edit; any other needs a reading in `live_facts.json` or the removal of its entry. |
| Confirmations | `formal/model/confirmations.yaml` | Open | What an agent last saw of an assumption. The owner confirms in the registry (`owner_confirmed_on`), and only the owner confirms a `decision`. A confirmation lasts 90 days; after that the assumption reads "cannot tell", and `check --deploy` fails if a P0 requirement rests on it. Write one only after looking. |
| Module design | `formal/model/design.yaml` | Open | The values each module unit decides for the covered milestone steps. Every formula of those steps has to follow from the axioms, the assumed facts and these values, and each value has to equal what the code shows. A formula about a measure of the code goes under `measured` with the reason. |
| Milestone acceptance | `formal/intent/acceptance.yaml` | `CODEOWNERS` | The requirement sentences each step has to show. An entry without `approved_on` reads assumed; only the owner's approval sets it. |
| 4. Modules | `formal/pinned/modules.yaml`, `formal/model/modules_ir.py` | `CODEOWNERS` (`formal/pinned/`) | 11-stratum `MOD-01..08` file-ownership partition and downward fault-immunity poset (`unit_run_dep`, `unit_converge_dep`, `unit_can_damage`). |
| 5. Milestones | `formal/intent/milestones.yaml` | `CODEOWNERS` | `M1 -> M4` (`V-M*`) topological delivery DAG. A step is delivered when every clause tagged with it is proved; the board shows what each step waits for. |
| Stage 1 sensors | `formal/model/ir.py`, `formal/model/plan_verify.py`, `formal/model/extractors/*.py`, `formal/model/probes/*.py` | Open | Pure declarative AST/plan binding (`< 600` lines/file, zero policy inequalities, no new `.sh`/`.py` regex scraping). `probes/` wraps SHA-256-cached black-box `show-policy` / `status` and sandbox behavioral probes (retiring legacy script checks like `release_train.py` `RESET_SLA_SECONDS`). |

Note: `formal/model/domains/` is an empty compatibility package imported by locked `formal/engine/registry.py`. **All files under `formal/intent/` and `formal/pinned/`** (including `live_facts.json` and `live_env_keys.json`) are `CODEOWNERS`-locked. `formal/model/` is directory-owned by `MOD-04.ctrl` (new files under `formal/model/` do not edit `formal/pinned/modules.yaml`), whereas `.agents/`, `.claude/`, and `scripts/` have no wildcard directory entry in `formal/pinned/modules.yaml`, so adding any new `.agents/skills/<name>/` or `scripts/*` file requires registering it in locked `formal/pinned/modules.yaml` + running `render-wiki` (and **any** edit affecting `formal/intent/*`, `formal/pinned/*`, `proposals.yaml`, `specs/*`, `facts.yaml`, or Status-Board verdicts requires `render-wiki`).

### Dimension 2 — Evidence and verdict states

| Level | State | Meaning |
|---|---|---|
| Input binding | `EXTRACTED` | Parsed directly from declarative repo files or resolved `tofu show -json` plan JSON. |
| Input binding | `LIVE` | Dated API reading in `formal/pinned/live_facts.json` (`CODEOWNERS`), valid for `<= 30` days. On day `> 30`, the recorded value stays bound in `scalar_bindings` (so violations still `FAIL`), while `PASS` reverts to `ASSUMED`.  |
| Input binding | `ASSUMED` (subset `PROXY`) | Unverified assumption (`ir.assume()`) or weaker surface check (`ir.proxy()`, never overridden by `LIVE`); a clause that was `proved` and now reads either fails `formal.engine ratchet`. |
| Clause state | `proved` | The facts entail the clause, with `EXTRACTED`/`LIVE` inputs only. |
| Clause state | `assumed` | Entailed, but one of its inputs is assumed or a proxy. Never `PASS`. |
| Clause state | `not_built` | The row's deliverable does not exist yet (`ir.pend()`). |
| Clause state | `cannot_tell` | No fact decides the clause, or a probe could not run (its error starts with `cannot tell`). |
| Clause state | `violated` | The facts contradict the clause, or a sensor reports an error. `check` and `verify-plan` fail. |

A `(Law, Gate)` row reads its lowest clause: `FAIL`, `PENDING`, `UNKNOWN`, `ASSUMED` or `PASS`. Only `FAIL` fails `check`. A change may not move a clause down this order or remove it: `formal.engine ratchet` compares with the base commit, so no list records progress.

### Dimension 3 — Provenance basis tags (4 tags)

- `external`: primary vendor or standards documentation (for priors).
- `measured`: benchmark, drill, or runtime measurement (for empirical baselines).
- `derived`: mathematical or causal derivation (for axioms and derived thresholds).
- `mandate`: explicit owner trade-off decision (required for every choice in laws/specs; an external link or whole-PR approval never substitutes for `mandate`).

## 3. `M1 -> M4` review flywheel

Work strictly in `exec_after` milestone order (`M1 -> M2 -> M3 -> M4`), one `V-M*` gate (`3-5` cards) per pass:

1. **Blind-review semantics.** Dispatch an isolated read-only subagent to re-derive natural-language intent vs. Z3 formula from source and tag each item `external`, `measured`, `derived`, or `mandate`. Surface ambiguities to the owner before changing ratified intent.
2. **Eliminate yellow states honestly.** Replace `ASSUMED` / `PROXY` / `UNDECIDED` bindings with real declarative `EXTRACTED` sensors or dated `LIVE` readings (`scripts/probe_live_facts.py`, overriding `ir.assume()` only — never `ir.proxy()`), plus a negative test that fails when the config is deliberately broken.
3. **Declare what you assume.** Starting on an assumption is allowed: declare it in `assumptions.yaml` in the same change, with how it ends. The board lists it until it is discharged.
4. **Judge the design before the code.** For a new plan or module design, write its values to `design.yaml` (or a copy) and run `.venv/bin/python -m formal.engine design [--design <file>]`. It fails when a covered requirement does not follow, and names the sentence, the values in conflict and the single value that would settle it. Values that differ from the code print as work to do.
5. **Link and tell the story.** When a sentence or a clause changes, update `requirement_links.yaml` and draft the stories that the owner judges. Ask the owner in plain words; the owner does not read formulas.
6. **Pin what changed.** Add or update the digests in `pinned_clauses`. Progress needs no edit, the ratchet reads it from the ledgers; the exception is a clause listed in `undecided_clauses`, which the owner takes off. Never weaken a law or delete a test to turn red checks green; a clause that has to fall back needs an owner entry in `formal/intent/waivers.yaml`.
7. **Verify and sync before opening a PR.** Use `.venv/bin/python` (system `python3` lacks `z3`/`networkx`/`hcl2`; in a git worktree prefix with `PYTHONPATH="$PWD"`). Run `bash scripts/check.sh` (read-only full CI gate; pass `--fix` to run `lib.names --generate` and `render-wiki` first, or `--python-only` to skip external CLIs), or individually:

```bash
.venv/bin/python -m formal.engine render-wiki
.venv/bin/ruff check .
.venv/bin/python -m formal.engine.hygiene
.venv/bin/python -m lib.names --check
.venv/bin/python -m formal.engine check
.venv/bin/python -m formal.engine --check-wiki
bash -n scripts/*.sh
.venv/bin/pytest -q
```
