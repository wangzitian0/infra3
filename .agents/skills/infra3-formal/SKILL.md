---
name: infra3-formal
description: How to prove an infra3 design against its requirements and milestones - the proof graph, one turn of the flywheel, and the older Z3 model that is being retired.
---

# infra3-formal: the proof graph, one turn of the flywheel, and the older model

Read [`formal/intent/GOAL.md`](../../../formal/intent/GOAL.md) first: the four layers, the kinds of node, the steps of the flywheel and what fails the check. The owner decides those. Section 1 says how to carry out one turn. Sections 2 and 3 describe the older model, which still runs and is not to be extended.

## 1. Flywheel: how to do one turn

One turn (a batch) takes one requirement from its confirmed wording (`formal/intent/confirmed.yaml`) to a set of lines that the owner can approve. Several batches run at once, one for each requirement. Use the repository's interpreter (`.venv/bin/python`, as `scripts/check.sh` does):

```bash
.venv/bin/python -I formal/engine/graph.py --write && .venv/bin/python -I formal/model/grounding.py
```

The first writes the board (`docs/wiki/Proof.md`, and `docs/wiki/proof/R-0xx.md` for each requirement); the second prints the grounding report, which says what checks each source and is not committed. No committed page holds a total: `graph.py --summary` prints the board's totals, as CI does on the summary page of each run. `--write` succeeds whatever the verdicts are, so the board always shows the current state; `--check` (in `scripts/check.sh` and CI) is what fails.

### 1.0 Start or resume

A turn's state is on GitHub and in the repository, never only in a conversation. `git fetch`, then read GOAL, the board on `origin/main` (`docs/wiki/Proof.md` and its pages: what holds, what is `proposed`, each `not_yet` with its issue), the open turn issues (`gh issue list --state open --search '"as lines" in:title'`), the questions on the roadmap (`gh issue view 254 --comments`) and the open pull requests (`gh pr list --state open`).

What waits for the owner: an open pull request of a turn without their approval at its head commit (`gh pr view <n> --json headRefOid,reviews`); each question of a 1.4 message with no answer under it, on a merged pull request too; each question on wangzitian0/infra3#254 with no answer under it; each `proposed` line of the board; and each `not_yet` that leaves them a choice.

What to do next, in this order:

1. A turn that is not on `main` yet (its issue is open, and the board shows no approved line of its batch): finish it. Apply an answer, fix a failing check or a conflict, merge at an approved head; with no pull request yet, write the batch and open one. A worktree (`git worktree list`) or a branch of the issue holds its unpushed work: go on there once nothing else writes to it. A pull request with none of this to do waits for the owner: go on.
2. Lines in `formal/model/proposed/` that no open pull request carries: finish their turn, so that the owner can approve them.
3. Older formulas that lines already on `main` replace and no open pull request retires (1.7; wangzitian0/infra3#435): retire them in a pull request of their own.
4. Otherwise pick the next requirement (1.1). A `not_yet` that the design can close is a turn of its own beside it (GOAL, step "Close"), under the issue that its text names.

**Claim a requirement before you work on it.** One batch takes one requirement; R-022 and R-023 share lines, so one batch takes both. Search the open issues for the id (`gh issue list --state open --search 'R-0xx in:title'`). With none, open the batch's issue (`feat(formal): state R-0xx as lines`, the task form, parent wangzitian0/infra3#254), then search again: when two are open for one requirement, the lower number keeps it, and the other batch closes its issue and picks again. The claim lasts while the issue is open.

**A batch writes the files of its requirement**, so that two batches write no file together:

| What | File |
| --- | --- |
| proposed lines, approved lines | `formal/model/proposed/R-0xx.yaml`, `formal/intent/blueprint/R-0xx.yaml` |
| design values it adds, and their tests | `formal/model/values/R-0xx.yaml`, `tests/test_design_values_r0xx.py` |
| links of the older model | `formal/model/links/R-0xx.yaml` |
| stories, waivers | `formal/intent/stories/R-0xx.yaml`, `formal/intent/waivers/R-0xx.yaml` |
| clause pins | `formal/pinned/ratchet/R-0xx.yaml` |
| declared assumptions | `formal/pinned/assumptions/<symbol>.yaml` |
| pages | `docs/wiki/{proof,requirements}/R-0xx.md` (generated) |

The indexes beside the pages change only when a line of them does, and Git merges them. `formal/intent/confirmed.yaml` and `acceptance.yaml` are one file each: edit only the entry of your requirement. A line, a value or a test of another requirement changes only when the batch claims that requirement too. The older model's code (`formal/model/specs/`, `world.py`, `axioms.py`, `extractors/`, `design.yaml`) is shared: delete only what your formulas alone used, and where Git still reports a conflict there, rebase and run the commands again. Never merge a generated page by hand.

**Batches can still meet through meaning**, with no conflict in Git: two that add the same value or line name, or one that changes a name the other's lines stand on. Each is green alone, and `main` turns red after the second merge (the graph check names the double; a stale page is named by the test). Search the values and lines before you name one. On a red `main`, the later batch opens a pull request that renames or regenerates.

### 1.1 Pick, then sort needs from means

Take the requirement you were given. With none given, GOAL's step "Pick" decides: the earliest delivery step (`formal/intent/milestones.yaml` order, the headings of the board) with a requirement that is not derived. Within that step, a requirement that already has lines comes before one that has none, and then the lowest id. Skip one that another batch has claimed (1.0), and one whose every sentence a claim already states: what it lacks is a `not_yet` to close or the owner's `complete`. Read every sentence of it, and the code and configuration that carry it out, before you write a line. Take the hosts and services that a need covers from the inventory (`facts.yaml`), not from the code that serves them: a host that runs none of that code is the gap.

Then sort what the requirement says. Its wording can hold three things, and only the first becomes a claim:

- **A need:** an outcome the owner wants, true or false whatever the design is (the worker's memory survives a rollback; nothing outside reaches the home network; staging is back within three minutes). Only a need becomes a claim (the owner's review of the first batches, wangzitian0/infra3#411).
- **A means:** a named tool, setting or mechanism (`accept_ra = 0`, an independent Git repository, Docker images). It is the design's: at most a promise and its values, and no claim while the owner has not kept it. Name the need it serves, and propose to the owner that the wording drops it (1.4, 1.5).
- **A list of failures to catch** (failed units, unhealthy containers, kills): no such list is complete. The need behind it is proof of health: a signal that says healthy, arrives on time, and raises an alert when it is missing or stale. What the signal covers is a promise: the need's row names it in a few words, and a listed failure that it does not cover is a gap of that promise. The health need is new wording: propose it (1.4, part 3); its claim is stated after the owner's answer, in the batch that carries the edit of 1.5 or the first batch after it.

A bound with no measurement and no decision of the owner behind it (a baseline times a factor, with no record of the measurement) is not a need yet: ask the owner which bound they want (1.4, part 4).

Note every sentence that this sort keeps out of the claims under `unstated` in the proposed file, with the word for it (means, list, undecided bound), until the owner drops it or keeps it. Kept, it is their need, and a later batch states it.

**The owner confirms the need table before the batch writes a line.** Send it to the owner in their language and post it on the batch's issue in English: parts 1 to 3 of the 1.4 message without the board's column (one row for each need, with the requirement's number; then the wording to change), and each bound that the owner has to choose. Start when the owner has answered, and record the answer on the issue. Needs that are settled here do not change the pull request after its approval.

One turn is one issue (the claim of 1.0), one worktree and one pull request; bring the issue's body up to date. The form asks whether production changes: `formal/intent/` is a production path of this repository (`AGENTS.md`), so the answer is yes, the pull request is the owner's to approve; add that nothing a host runs or stores changes.

### 1.2 Write the lines

Draft in `formal/model/proposed/R-0xx.yaml`; the format is in `formal/intent/blueprint/README.md`. A batch is about ten lines and is closed: everything a claim of the batch stands on is in the batch or already approved.

- **Claim:** one need of the requirement (1.1), with the requirement's own number and nothing the requirement does not say. A sentence that states several needs gives several claims. A requirement speaks of what happens, not of what is configured: a time bound is a bound on the outcome. Where the sentence states a relation that has to hold between design values (a warning level that leaves the reaction time before a ceiling), the claim is that relation in the design's value names, and it stands on the promises over those values: add no rule, assumption or new variable to it. Do not change a number to make the claim hold.
- **Rule:** how an outcome in the world (hours lost, money spent) follows from the design. No check compares a rule with the code: the engine takes it as given, and a wrong one makes the board call a claim derived. Before proposing one, derive it by hand from the moment each event happens (a report leaves when its run sends it, not when the run starts) and ask the reviewer to break it. It states the worst case, not the usual one. Each wait is a term of its own in the formula: the time until someone notices (an alert, a check), the wait for the next scheduled run, the time the action takes. Count from the event that the requirement's sentence counts from (a machine's last report, not its last heartbeat), and follow the code from that event to the outcome. For an alert the terms are at least: the line after which a reading counts as stale, the wait for the next check, and each further check that has to agree before the message is sent. Where the checker can itself be what is down, whatever watches the checker gets a rule of its own, with one more term where it goes by another reading than the sentence does (the time from the last report to the last heartbeat). A rule never assumes that a step always succeeds. A term that the code has no number for leaves a gap; it does not move into an assumption. The owner's judgment is a rule's only ground (`kinds.yaml`), so they have to be able to judge it from its sentence; most rules are a sum of waits. Where they could not (how a kernel switch behaves), the statement above it is probably a means (1.1), or the outcome lies outside the repository and a check can read it (below).
- **Assumption:** what a rule, or a claim, needs from a person or from the world, named as the weakest statement that makes the rule true and that someone could check. "Every run succeeds" is not one unless the owner set it as the premise of a figure (as for the backup loss figures); "a stale-backup alert is repaired before the next scheduled run" is. Two rules that need different things from the world get an assumption each, and each has to be able to be true in the case its rule is about: "the evaluator runs its checks on schedule" is no premise of the rule for the evaluator's own machine being down. An assumption has no formula. Where the design holds the number, the sentence names it ("the planned reaction time") and the rule uses the design value; a number that only a person or the world holds (hours until a replacement machine is ready) stands in the sentence and, the same, in the rule's formula.
- **A need that rests only on something outside the repository** (a router, a vendor console) stands on one assumption that states the outcome and that a check can read directly: a scan from outside finds no open port. The assumption states the claim's outcome, no narrower, and the claim's formula is the assumption's name, with no rule between them. Do not write one assumption for each setting and a rule about how the settings combine: the owner cannot judge either. This shape is for an outcome that no design value in the repository bears on. Where the repository sets part of it, the claim stands on the promise over those values and on a rule that the owner can judge, so that a changed value breaks the claim. The board calls a claim on an unread assumption derived; the grounding report lists it, and 1.4 says how to show it.
- **Promise:** what one module guarantees about its own design values. One promise for each module and need, not one for each setting. State the bound that the module keeps, not the numbers that the design chose today (`period + slack + run_max <= 60`, not `period == 40`): the design can then be tuned inside the bound without a change to an approved line, and a change that breaks the bound shows as a gap, with its numbers, on the promise. Give every quantity in a bound its lower limit too (`0 <= slack`), or the worst case is built from negative numbers. Name the exact number only where the owner chose that number. A claim gets a design value only through a derived promise. A number or a behaviour that has no value yet is the other case (below): the promise names it and carries the gap.
- **Design value:** a setting that the design chooses; the code follows it, and a test in `tests/test_design_values*.py` shows that it does by reading the code and comparing it with `design_value("name")`. A new value goes in `formal/model/values/R-0xx.yaml`, and its test in `tests/test_design_values_r0xx.py`; `formal/model/design.yaml` gets no new entry: the older model reads it. Stating a requirement records the design as it is built: the value is what the code has today, and its test comes with it. A number that nothing has built yet (a lock period set by hand, an alert that does not exist) is a change of design, not part of stating: leave it out, and the promise shows a gap ("nothing it stands on speaks of ..."), or propose it in a turn of its own (GOAL, step "Close"), where the value comes first and the code and its test follow. Until they do, the grounding report lists the value as checked by nothing, with the claims above it. A declared number that no code acts on (a planning figure) is a value; say under your readings that nothing measures it.
  - A behaviour that is no constant in the code (a script reports something or does not) is a yes/no value named for the behaviour. Its test runs the code and watches the behaviour; it does not match the code's text. It runs the code with nothing on `PATH` but fakes of the commands it calls (`docker`, `systemctl`, `sudo`): the real ones delete images and stop services. Code in another language gets fakes of what it reaches outside itself: the network, the clock, a file of secrets. A behaviour that differs by kind of host gets one value per kind.
  - A test reads configuration through its own format (YAML, JSON, a tool's own output) where it has one.
- A sentence and its formula say the same thing with the same numbers. Note the sentences of the requirement that no claim states yet under `unstated` in the proposed file; they stay there until a later batch states them. The approved file has the same key for notes that the owner approved; a turn does not write there.

Then run the two commands above and read the board. For each line it says what approving it would give: derived, a gap with its numbers, blocked, or a conflict with the lines that fight. A claim that bounds an outcome shows a shortfall as a gap with its numbers. A claim that is a relation between design values shows a shortfall as a gap in its row and, under the tallies, as lines that fight with the promise over them; the check fails on approved lines that fight. So where the requirement speaks of what happens (how far apart two reports are), state the outcome through a rule; where it really is a relation between settings, the conflict is the finding: report it (1.4, part 4, with the issue that will close it) and do not move the claim into the approved file.

### 1.3 Never, to make a line hold

Change a requirement's number or wording, an existing design value, code, a test, the engine, or `formal/intent/kinds.yaml`. Changing a design value is a change of design with a turn of its own (GOAL, step "Close"): the code follows it, and its test fails until the code does. A gap is a result. Show it with its numbers. Only the owner closes a gap in a claim; a gap in a promise is closed later by a design and code change of its own (GOAL, step "Close").

### 1.4 Ask the owner

The owner judges needs and trade-offs, not the design, and reads in their language (the repository stays in English). Send one message of this shape, and nothing longer. Number the rows of parts 2 to 4 in one run, so that an answer can name a row.

1. One line: which requirement.
2. **The needs, for the owner to judge.** A table, one row per claim: the sentence in the owner's words, with its number where it has one, and what the board gives, in plain words: holds (derived); not met, with the worst case (a gap with its numbers); nothing in the design speaks of it (a gap with none); blocked, by which line; in conflict, with which lines. A claim that the grounding report lists as following from a source that nothing checks never reads "holds": it reads "unchecked", with the source's sentence (an assumption, or a value that no test follows) and what would check it. The question is whether each row is what they want and whether a need is missing.
3. **Wording to change.** Each means and each list that the requirement's text names today, with the need it serves, and each need that you propose as new wording (1.1). Each row carries your proposal; the owner can accept the whole part in one word.
4. **Decisions, only where one is needed.** Every line that carries a `not_yet`, a promise included, has a row: what is missing, the worst-case number, the situation that produces it in one or two sentences, and the issue that will close it. A gap in a promise is the agent's to close (GOAL, step "Close") and is no question. Ask only where closing a gap would change the requirement's number or scope, or undo an earlier decision of the owner: then give the two ways to close it and which one you would take, and why. Every new rule: its sentence, and the sum term by term where it is one. Every source that nothing checks yet (an assumption that nothing reads, a value that no test follows): how the owner can look today (one command or one screen), and the issue that will build the check (search first, and open one when there is none). Approving it makes the claim count on the owner's word, or on a design that no code follows yet, until the check exists. Every bound that the owner has to choose (1.1).
5. **What else the proof stands on.** It is approved with the pull request, and no decision is asked here: each assumption that something reads, with what reads it and how often; and one line for promises and values: they are in the pull request, the engine derives the promises, and tests compare the values with the code.
6. Your readings: each place where the requirement's words left a choice and you made one, the sort of 1.1 first. Then what the batch leaves out.
7. How to answer: a row number and the new wording or number; a row of part 2 without an answer stands as stated; a change of the requirement's wording or number (parts 3 and 4) needs the owner's word (1.5); approving the pull request approves all its lines.

Before you send it, an independent read-only reviewer checks the head commit: every claim against the requirement's wording and number and that it states a need and no means (1.1), that every sentence of the wording is a claim, under `unstated`, or in part 3 of the message, each assumption that a claim stands on directly against that claim's outcome and that no design value in the repository bears on it, every rule's sum against the code, term by term and from the event that the requirement's sentence counts from, whether each assumption of a rule can be true in the case the rule is about, every value against the code, the message against the board, and whether a line or a test that held before is weakened. It states whether the check gets stricter, equal or looser (`AGENTS.md`, "Merge gate"), and its verdict goes in the pull request.

The pull request moves the batch's lines from the proposed file into `formal/intent/blueprint/R-0xx.yaml`, unchanged, and names the turn's issue. Open it before you send the message, so that the message can link it; an answer that changes a row changes the pull request. Post the message on the pull request too, in English, and then each answer: a later session finds them only there. The owner's approval of that pull request is the approval (`AGENTS.md`, production path 3): it merges only at the head commit that they approved. Never list a requirement under `complete`: only the owner says that its claims state all of it.

A line with a gap carries the `not_yet` you propose; without it the check fails. Its text is the reason and the issue that would close it: search first, and open one with the repository's issue form when there is none. Where only the owner's rewording of the requirement can close it, the text says that. A defect that you found in the code gets its own issue, with the evidence. A blocked line carries no `not_yet`: the board names what blocks it.

### 1.5 When the owner changes a requirement

Then, and only then, edit its sentences in `formal/intent/confirmed.yaml`: in the same pull request as the lines, or in a pull request of its own, under its own issue, when no approved or proposed line states a changed sentence; otherwise the lines, their `unstated` notes and `complete` change with it. Either way the reviewer of 1.4 reads the head, and one short message names the changed rows of the 1.4 message. A changed title also needs the two commands at the top.

The owner approves the head commit (`AGENTS.md`, production path 3) and reads the description to do it, so it hides nothing: one table row for each old sentence with what happens to it (reworded, split, merged, dropped), each new sentence, every bound that gets weaker, everything that leaves the text (an outcome as much as a tool), each older clause that moves to `unstated`, and each story or acceptance entry that moves or leaves. It says which rows the owner answered, and in which words. A row of your proposal (1.4, part 3) that they have not answered stays out of the edit: an answer that names one row of a table is no answer to the others. Name each such row in the message as unanswered, in one line, and add it on their word. A new need that the owner has not answered is never in the edit.

The older model pins each sentence by a digest of its text (`formal.engine.requirements.sentence_digest`). `.venv/bin/python -m formal.engine check` names what is left after each step:

- **A reworded sentence:** replace the old digest in `formal/model/links/R-0xx.yaml`, `formal/intent/stories/R-0xx.yaml`, `formal/intent/acceptance.yaml` and wherever else it is pinned (`grep -rn <digest> formal/ tests/`). Read each story of the sentence against the new wording, and tell the owner of one that no longer fits; a judged story does not keep `judged_on` under new wording.
- **Its link:** under `missing`, what the older formula does not state of the new sentence (a formula that still compares with the old number does not state the new one); under `note`, what the formula asks beyond the sentence. Write what the formula reads, no kinder: a count that an assumption supplies is assumed, not counted. A sentence that no formula states gets a link with no clause and a `note`.
- **A dropped, split or merged sentence:** each older clause stays linked to a sentence that remains or is new and that carries its need. A clause whose need no sentence states any more is listed under `unstated` in the links file, with the reason, and keeps running; dropping that formula is the owner's (a `gone` line in `formal/intent/waivers/R-0xx.yaml`), or it goes with the batch whose approved lines state it (1.7). What an old link noted as missing stays, on the link or the `unstated` entry that remains. The sentence's stories and acceptance entries move the same way or leave. A test pin of a dropped sentence moves to the sentence that carries its need; where none does, the description names the pin that goes.
- **Mutation cases** (`tests/test_design_mutations.py`) match sentence text. Retarget a case whose text is gone to the same kind of breakage on a sentence that exists, keep its name and what it expects, and run the cases that edit requirement text.
- **The same fact elsewhere:** search the other requirements, the stories, the module contracts (`formal/pinned/modules.yaml`) and the code for the same fact with another number, and show the owner each pair and which number is enforced.
- Run `.venv/bin/python -m formal.engine render-wiki`.

### 1.6 Ground the sources

- **A value:** the test of 1.2. The grounding report counts the value as checked from the `design_value("name")` call.
- **An assumption:** a dated reading under the assumption's own name in `formal/pinned/live_facts.json`, which the owner approves. `scripts/probe_live_facts.py` writes that file and reads only GitHub today. A turn adds no reading: it says in the message what would read each new assumption (1.4, part 4), and that check is built afterwards under an issue of its own (GOAL, step "Close").

Never add a code reader under `formal/`.

### 1.7 Retire what the batch replaces

The batch's pull request also deletes from the older model (GOAL, step "Retire"). Sort every formula of the requirement (`formal/model/links/R-0xx.yaml`: its links, and `unstated`):

- **Replaced:** approved lines, this batch's included, state all that it states; each of them reads derived on the board (a gap, a blocked line or a conflict replaces nothing); every value and assumption under them, through their promises, has a check in the grounding report; and nothing in the formula expires that the proof graph does not expire too (a live reading that goes stale, a confirmation that runs out: wangzitian0/infra3#412).
- **Kept:** anything else, and the formula stays whole. A proposed line replaces nothing.

For a replaced formula, delete it and its pin (`formal/pinned/ratchet/R-0xx.yaml`), then what only it used (`git grep` each name): reader code, `World` symbols, axioms, a declared assumption, and the tests that only tested the reader. A test of what the code does stays; one that used the formula as its example takes one that stays. Then:

- A sentence with no formula left keeps its link, with a `note` that names the line.
- In `formal/intent/waivers/R-0xx.yaml`, a `gone` line for `clause:<law>/<tag>` and one for `sentence:<law>/<digest>#clause:<law>/<tag>`, and `to: not_built` for `sentence:<law>/<digest>` when it has no formula left. Each reason names the replacing line. The owner's approval of the pull request is what adds them.
- The description has one row for each older formula: replaced (by which line, tied to the code by which test) or kept (why). The ratchet passes a removed sentence or declared assumption in silence, so name each one there.
- Run `.venv/bin/python -m formal.engine render-wiki`, then `check --check-wiki` and `ratchet --base origin/main` of `formal.engine`, and the tests that used a removed name.

### 1.8 Before the pull request

Run these, and leave the rest to CI:

```bash
bash scripts/check.sh --pre
.venv/bin/python -I lib/hygiene.py
.venv/bin/python -m pytest tests/test_design_values*.py tests/test_graph.py tests/test_parts.py -q
```

The first line checks the graph, the code style, the names and the shell scripts.

A turn that changed more than lines, values and their tests also runs `bash scripts/check.sh`. In the pull request's checklist, tick what you ran and write "CI" beside the rest. `render-wiki` is for the older model's sources (1.5, 1.7); lines and values need the two commands at the top only.

## 2. The older model: universal formal verification discipline

1. **Separate constants, causal physics, and target properties.** Environment priors `c` carry no design choice. Causal axioms `y = f(x, c)` model objective state and failure propagation with **zero target thresholds** (`<= Target` never belongs in an axiom). Target specifications assert desired bounds `y <= Target` separately so changing a goal never forces rewriting physical laws.
2. **Reject tautologies and vacuous proofs.** Never pre-compute a policy inequality in Python and pass a boolean `ok` into Z3 ("prove A from A"), and never leave hypotheses unsatisfiable. Every specification requires a non-vacuous proof: an inhabited `SAT` witness, `UNSAT` logical entailment, and a concrete dual counterexample when a clause is omitted.
3. **Explicit trust-base accounting.** Separate proved facts from assumptions and partial proxies — a precondition checked on 3 of 4 paths is an assumption, not an invariant. Unproved assumptions and weak proxies never report `PASS`; shrink them monotonically in topological order.
4. **Declarative seam vs. imperative probe boundary.** Formalize declarative configs and resolved plans in Z3. Keep imperative scripts outside static source-text regex scraping; verify script behavior with `pytest` and black-box `show-policy` / `status` probes.
5. **Isolated per-gate adversarial blind review.** Auditing dozens of requirements in one context degrades into surface name-matching. Review one milestone gate (`3-5` items) per isolated read-only subagent pass, re-deriving semantics from source before pinning any clause.

## 3. The older model: `infra3` mapping (3 orthogonal dimensions)

### Dimension 1 — Objects and directory boundaries

| Role | Path(s) | Lock | Contract |
|---|---|---|---|
| Verification engine | `formal/engine/`, `formal/__init__.py`, `lib/__init__.py`, `lib/hygiene.py`, `lib/pinned/`, `formal/pinned/ratchet.yaml`, `formal/pinned/ratchet/` | `CODEOWNERS` | • `lib/hygiene.py`: Stage 0 `gitleaks`, IP/CJK `<= 5%`, `yamllint`/`actionlint`/`zizmor`, playbooks (does **not** run AST anti-cheat or the harness-symlink check).<br>• `formal.engine check`: `registry.py:detect_untracked_ir_literals` (blocks hardcoded `b["k"] = True`), `prove.py` (`prove_laws` non-redundancy + `prove_non_vacuous`), `verify.py` (`pinned_clauses`, one state per clause), **`R-012` harness-link check** (`validate_harness_links`: `.claude/skills` and `CLAUDE.md` must be symlinks to `.agents/skills` and `AGENTS.md`), and **`R-016` `modules.yaml` partition**.<br>• `formal.engine verify-plan`: per-stack `tofu show -json` plan gate over `COVERED_PLAN_STACKS` (checks mapped gates directly).<br>• `formal.engine --check-wiki`: parity of `Requirements.md` and `requirements/` (incl. `owned_paths`).<br>• `formal.engine ledger`: one state per clause as JSON.<br>• `formal.engine ratchet [--base <ref>]`: fails when an obligation of the base commit fell back or disappeared; the base ledger comes from the base commit's own engine, A new assumed literal fails too, and so does a formula that no longer stands for a sentence. Only an entry in `formal/intent/waivers/` excuses an id, and only to the state it names. An open clause may not turn assumed by resting on an existing assumption, a broken one may not turn not built or cannot tell, and `check` fails a clause that the axioms prove alone unless `ratchet/` `true_by_model` lists it. A clause that no fact decides has to be listed in `ratchet/` `undecided_clauses`, and taking it off once it reads decided is an owner edit, so that an axiom alone cannot close it. `ci` compares with the previous tip of the branch and with the commit that `production.json` pins. |
| 1. Priors (`c`) | `lib/pinned/priors.yaml` | `CODEOWNERS` | External vendor caps, outage rates, and measured baselines with primary sources. |
| 2. Causal axioms (`y = f(x, c)`) | `formal/model/axioms.py`, `formal/model/world.py` | Open | Objective physics (`axioms.py`) and Z3 graph `TransitiveClosure` (`world.py`); **no target thresholds**. Keep `release_train_axioms` first (`AXIOMS[0]`). A threshold (`<= Target`) slipped into `axioms.py` is **not** caught by `pinned_clauses` (and `prove_laws` / `prove_non_vacuous` check whole-law redundancy, so single-clause leaks in multi-clause laws are not caught automatically) — reject in blind review. |
| 3. Laws & specs (`y <= Target`) | `formal/intent/confirmed.yaml`, `formal/model/proposals.yaml`, `formal/model/specs/*.py` | `CODEOWNERS` (`formal/intent/`, `formal/pinned/`) | 3-way split: `confirmed.yaml` (or unlocked `proposals.yaml`) holds natural-language clauses & `params:`; `specs/*.py` holds Z3 `(gate, tag, expr)` predicates & `F-*` theorems; `formal/pinned/ratchet/` `pinned_clauses` SHA-256-pins each `(gate, expr)` pair. Proposal fork: **text-only** drafts in `proposals.yaml` (`predicate` omitted) stay unlocked and non-blocking, whereas registering `@register_spec` for a `Proposal` (e.g. `R-027..R-030`) triggers `clause_pins()` over all `SPECS` and requires locked `formal/pinned/ratchet/` (+ `formal/intent/milestones.yaml` for new `V-M4-*` gates). |
| Requirement links | `formal/model/links/` | Open | Each sentence of an active law names the clauses that stand for it, keyed by the digest of the sentence. A reworded sentence loses its link: read it again, then write the new digest. A clause that no sentence states goes under `unstated` with a note. `missing` names the part that no formula states; such a sentence is never proved. |
| Stories | `formal/intent/stories/` | `CODEOWNERS` | Concrete situations with a `pass` or `reject` verdict that the formulas of one sentence must reproduce. Draft 2-3 per sentence without `judged_on`; only the owner's verdict sets it. `given` names World symbols that the axioms do not derive. A judged entry also names `judged_clauses` and, if the link has one, `judged_missing`; a changed link puts it back to assumed. A sentence is confirmed only when all its stories are judged. |
| Assumption registry | `formal/pinned/assumptions/` | `CODEOWNERS` | Every `ir.assume()` symbol is declared with how it ends (`api_read`, `host_probe`, `drill`, `inspection`, `repository`, `decision`) and its issue. An undeclared one fails `check`. Only a `repository` one may stop being assumed by an extractor edit; any other needs a reading in `live_facts.json` or the removal of its entry. |
| Confirmations | `formal/model/confirmations.yaml` | Open | What an agent last saw of an assumption. The owner confirms in the registry (`owner_confirmed_on`), and only the owner confirms a `decision`. A confirmation lasts 90 days; after that the assumption reads "cannot tell", and `check --deploy` fails if a P0 requirement rests on it. Write one only after looking. |
| Module design | `formal/model/design.yaml` | Open | The values each module unit decides for the covered milestone steps. Every formula of those steps has to follow from the axioms, the assumed facts and these values, and each value has to equal what the code shows. A formula about a measure of the code goes under `measured` with the reason. |
| Milestone acceptance | `formal/intent/acceptance.yaml` | `CODEOWNERS` | The requirement sentences each step has to show. An entry without `approved_on` reads assumed; only the owner's approval sets it. |
| 4. Modules | `formal/pinned/modules.yaml`, `formal/model/modules_ir.py` | `CODEOWNERS` (`formal/pinned/`) | 11-stratum `MOD-01..08` file-ownership partition and downward fault-immunity poset (`unit_run_dep`, `unit_converge_dep`, `unit_can_damage`). |
| 5. Milestones | `formal/intent/milestones.yaml` | `CODEOWNERS` | `M1 -> M4` (`V-M*`) topological delivery DAG. A step is delivered when every clause tagged with it is proved; `render-wiki --summary` shows what each step waits for. |
| Stage 1 sensors | `formal/model/ir.py`, `formal/model/plan_verify.py`, `formal/model/extractors/*.py`, `formal/model/probes/*.py` | Open | Pure declarative AST/plan binding (`< 600` lines/file, zero policy inequalities, no new `.sh`/`.py` regex scraping). `probes/` wraps SHA-256-cached black-box `show-policy` / `status` and sandbox behavioral probes (retiring legacy script checks like `release_train.py` `RESET_SLA_SECONDS`). |

Note: `formal/model/domains/` is an empty compatibility package imported by locked `formal/engine/registry.py`. **All files under `formal/intent/` and `formal/pinned/`** (including `live_facts.json` and `live_env_keys.json`) are `CODEOWNERS`-locked. `formal/model/` is directory-owned by `MOD-04.ctrl` (new files under `formal/model/` do not edit `formal/pinned/modules.yaml`), whereas `.agents/`, `.claude/`, and `scripts/` have no wildcard directory entry in `formal/pinned/modules.yaml`, so adding any new `.agents/skills/<name>/` or `scripts/*` file requires registering it in locked `formal/pinned/modules.yaml` + running `render-wiki` (and **any** edit affecting the older model's sources — `formal/intent/confirmed.yaml`, `stories/`, `acceptance.yaml`, `milestones.yaml`, `formal/pinned/*`, `proposals.yaml`, `specs/*`, `facts.yaml` — or Status-Board verdicts requires `render-wiki`; the proof graph's lines and values do not).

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
