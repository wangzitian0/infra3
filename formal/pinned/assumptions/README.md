# What the formal check may assume, one file for each symbol

And how each assumption ends. Owner-locked. `<symbol>.yaml` declares that one symbol under
`assumptions`. `discharge`: `api_read`, `host_probe`, `drill`, `inspection`, `repository` or
`decision`. Only a `repository` one may be closed by extractor code; any other needs a live reading
(`live_facts.json`) or the removal of its file. The owner confirms here
(`owner_confirmed_on: YYYY-MM-DD`). What an agent saw goes in `formal/model/confirmations.yaml`;
it cannot confirm a `decision`.
