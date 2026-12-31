# Plan policies

Conftest policies over `tofu show -json`, run beside `formal.engine verify-plan`: both must pass
(issue 496). `../run_iac_stack.sh` runs them wherever it checks a plan.

## Layout

| Path | Holds |
|---|---|
| `lib/` | Shared readers of a plan. No `deny` rule: a stack picks what applies to it |
| `stack/<name>/*.rego` | `package main`, the `deny` rules of one stack |
| `stack/<name>/fixtures/` | Plans: `pass-*.json` and `fail-<code>--*.json` |

`<name>` is the stack directory without `stacks/`, with `/` written as `_`:
`30-apps/production` is `30-apps_production`. A stack not ported yet holds only `NOT_PORTED`; a
stack that `verify-plan` covers and that has no directory fails the check.

## Port a stack

Remove `stack/<name>/NOT_PORTED` and fill the directory. Nothing else changes: the wrapper, the workflows and the test find it.

1. Read the stack's branch in `formal/model/extractors/plan_*.py` and its rows in
   `formal/engine/verify.py` (`COVERED_PLAN_STACKS`), and every test that expects `FAIL` for it.
2. Write the `deny` rules. Start each message with a `[code]`; name no value. The inventory is
   `facts.yaml`, passed as data: `data.machines`, `data.domain`.
3. Include an `empty plan` rule. The wrapper refuses a policy set that accepts `{}`.
4. Add fixtures: at least one `pass-`, and for each rule a `fail-` plan that only that code denies.

`tests/test_plan_policy.py` then checks, for every directory: each pass fixture passes, each fail
fixture is denied with the code in its name, the older check gives the same verdict, and switching
off any one rule changes the verdict of some fixture.

Put a rule in `lib/` only in its own pull request, since every stack reads it.

## Run

```sh
pytest tests/test_plan_policy.py   # needs conftest and yamllint on PATH
```
