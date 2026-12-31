# What the formal system is for

Read this before any change under `formal/`. The owner approves this file.

AI edits a few thousand lines well, and often breaks one design trade-off while it fixes another.
The formal system proves that a module design keeps the requirements and delivers the milestones,
so that the owner need not read the design, and it shows where a design departs from theirs.

**It proves a design. It does not look for defects in code.** Whether the code does what the
design says is for tests in the code: the code follows the design, never the other way round.

## Four layers, by how often they change

| Layer | Changes | What it is | Where | Who decides |
|---|---|---|---|---|
| Engine | rarely | Derives each node from the kinds below it, finds conflicts, and writes the board. It holds no node and no rule about a kind; only its loader knows which files the nodes come from. | `formal/engine/graph.py` | the owner |
| Mechanism | sometimes | The kinds of node, what each may stand on, what grounds a source, and the steps of the flywheel. | `formal/intent/kinds.yaml`, this file | the owner |
| Proof content | all the time | The nodes. | approved lines: `formal/intent/blueprint/`; proposed lines: `formal/model/proposed/`; design values: `formal/model/design.yaml` and `formal/model/values/` | the owner approves a line; agents propose lines and choose values |
| Code | all the time | Services, hosts, scripts, and the tests that compare the code with the design values. | `tests/test_design_values*.py` and the rest of the repository | agents |

A change belongs to the highest layer that can hold it. A new requirement, rule or module promise
is content. A new kind of node, or a new edge between kinds, is mechanism. The engine changes only
when the way of deriving changes.

The code depends on the formal side, never the reverse: a test reads a design value and compares
the code with it. The formal side reads code in one place only, and decides nothing there:
`formal/model/grounding.py` scans for the tests and readings that check a source, and prints
them on the summary page of each CI run. Agents own that scan.

## The graph

```
value ──> promise ──┐
            rule ───┼──> claim ──> requirement ──> milestone
      assumption ───┘
```

A node may stand only on the kinds its kind lists (`kinds.yaml`). So a design value can keep or
break a module's promise, and nothing else; a claim follows from promises, rules and assumptions,
whatever the detailed design is.

- **Source** (value, assumption, rule): nothing derives it, so something outside the graph has
  to ground it: a test that compares the code with a value, a check that reads the world, the
  owner's judgment of a rule. The grounding report counts the sources in use that have one.
- **Middle** (promise, claim, requirement): it has to be derived from the kinds below it, and
  something has to stand on it. A promise, rule, assumption or value that nothing stands on is
  marked unused.
- **Sink** (milestone): the sum of the requirements due at it. Only modules that a step or an
  earlier step delivers count for what is due at that step.

A limit that the code has to stay under (a size, a ratio, a count) is a design value: the value
is the limit, and the test measures the code against it.

| State | Meaning |
|---|---|
| `given` | A source. |
| `derived` | It follows from nodes that hold. |
| `blocked` | It follows on paper, but stands on a node that does not hold. |
| `gap` | What it stands on allows a situation it forbids; the board gives the numbers. |
| `conflict` | Approved nodes cannot all be true; the board names them. |
| `open` | A requirement or a milestone with a part that is not derived, or a requirement that the owner has not listed under `complete`: only they can say that its claims state all of it. |
| `proposed` | Not approved. No verdict stands on it; the board says what approving it would give. |

Progress is one number: requirements that hold, of those confirmed. It is the `requirement` row
of the totals, which CI prints on each run's summary page (`graph.py --summary`). No committed
page holds a total: two changes would both rewrite it. Only the engine writes the board.

## One turn of the flywheel

1. **Pick.** The board (`docs/wiki/Proof.md`) lists the requirements by delivery step. Take the
   earliest step with a requirement that is not derived, and one requirement of it that no other
   batch has claimed. Each requirement has its own files, so several batches run at once, and the
   owner confirms a batch's needs before it writes a line.
2. **Propose.** An agent writes its claims, and the promises, rules and assumptions they stand
   on, in the proposed file: one plain sentence and one readable formula each. This needs no
   approval and changes no verdict.
3. **Look.** The board says what approving each line would give: derived, a gap with its numbers,
   a conflict with the lines that fight.
4. **Approve.** The owner judges the sentences. A pull request moves the approved lines, unchanged,
   to the approved file; the owner's review of that file is the approval. A line that does not
   hold yet carries `not_yet` with the reason. The owner lists a requirement under `complete`
   when its claims state all of it.
5. **Close.** A gap in a claim: the owner changes a promise, a rule or the requirement. A gap in a
   promise: an agent changes the design value, then the code, and adds the test that compares
   them. An assumption that nothing reads: an agent builds its check. No line is softened to turn
   the board green.
6. **Retire.** A pull request that approves lines, or closes a gap, also deletes what the approved
   lines then replace in the older model: each formula whose whole content they state, derived and
   checked, with the readers and tests that only served it. What no approved line states stays.

## What fails the check

- Approved lines that cannot all be true, whether or not anything stands on them.
- An approved line with a gap and no `not_yet`.
- An approved line that holds and still carries `not_yet`: the exemption goes when its reason goes.
- A page of the board that differs from what the engine writes, or one that the engine does not
  write.

So what holds has to keep holding, and what does not hold yet is a list the owner has seen. A
proposal never fails the check.

## Why an agent cannot turn it green alone

A verdict reads the engine, the kinds, the approved lines and the design values. All but the
values need the owner's approval. A design value is a plain name with a number or yes or no, and
it can only keep or break a promise. The engine imports nothing from this repository, and CI runs
it before any repository code.

## A green board can still be wrong

1. A line is false, or is not what the owner meant: the owner reads each one.
2. An assumption is false: the check that reads the world guards it.
3. The code does not have a design value: the test that compares them guards it.
4. A requirement was never written: no proof finds it.
5. The grounding report reads code. It shows that a test or a reading names a source, not that the
   check is a good one.

The older model (`specs/`, `axioms.py`, `extractors/`) still runs in `formal.engine check`. It
counts nothing here. Do not extend it; each approved batch takes its part out (step "Retire").
