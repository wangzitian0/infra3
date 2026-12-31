# Approved lines, one file for each requirement

The approved nodes of the proof graph. A line is here because the owner approved it. Agents
propose lines in `formal/model/proposed/`, in this same format, and the owner's approval of a pull
request moves a line here unchanged. The kinds are in `formal/intent/kinds.yaml`.

`R-xxx.yaml` holds `nodes`, and may hold `complete` and `unstated` for `R-xxx` only. A line that
two requirements stand on is in one file of the two.

```yaml
nodes:
  <id>:
    kind: assumption | rule | promise | claim
    says: one plain sentence
    formula: comparisons, + - * /, and, or, not, implies(a, b)   # an assumption has none
    module: MOD-xx    # a promise: the module that makes it
    of: R-xxx         # a claim: the requirement it is a sentence of
    not_yet: why      # it is known not to hold yet; without this, a gap fails the check
```
