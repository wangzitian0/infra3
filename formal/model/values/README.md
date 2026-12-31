# Design values, one file for each requirement

Every new design value goes here, whatever the older model knows, in the file of the requirement
that first needs it. A test in `tests/test_design_values*.py` shows that the code follows it.
`formal/model/design.yaml` gets no new entry (the older model reads it). Same shape as `units`
there; a value lives in one place only. When the older model is retired, `design.yaml` folds into
these files.
