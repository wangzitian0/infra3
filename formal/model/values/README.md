# Design values, one file for each requirement

Every new design value goes here, in the file of the requirement that first needs it. A test in
`tests/test_design_values*.py` shows that the code follows it. `formal/model/design.yaml` holds the
older entries and gets no new one; a value lives in one place only. Same shape as `units` there.

A value is what the code has today. Where the design wants another one, the target stands beside it
as `# design: ...`; no verdict reads it, and `formal/model/grounding.py --at-design` shows what would
follow from it, also without the drills and observations that `formal/model/at_design.yaml` names. What nobody has shown counts as not done: `false`, 1 where the design asks for 0, 0
for something that never ran. So do a drill and an act of a person. The change that builds a thing
changes the value, its note and its `not_yet` together.
