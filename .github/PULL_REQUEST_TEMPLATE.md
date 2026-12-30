## Summary

- 

## Changed choices

<!-- List every changed design/law choice as: old value -> new value (reason + mandate link), or write "none". -->
- none

## Verification

- [ ] `ruff check .`
- [ ] `python3 -m lib.names --check`
- [ ] `python3 -m formal.engine.hygiene`
- [ ] `python3 -I formal/engine/graph.py --check`
- [ ] `python3 -m formal.engine check`
- [ ] `python3 -m formal.engine ratchet`
- [ ] `pytest -q`
