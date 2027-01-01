# Design values, one file for each requirement

Every new design value goes here, in the file of the requirement that first needs it. A test in
`tests/test_design_values*.py` shows that the code follows it. `formal/model/design.yaml` holds the
older entries and gets no new one; a value lives in one place only. Same shape as `units` there.

Where the design is ahead of the code, the value is what the design asks for, and `# today: ...`
beside it is what the code has. The older test then holds the code to today's value, a second one
fails as expected, and `formal/model/grounding.py` says that the code does not follow it yet. The
change that builds it removes the note.
