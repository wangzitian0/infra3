"""Relation kinds of the environment-variable graph, shared by extractor, RepoIR and World.

This module imports nothing: env_graph.py must stay importable with the base dependencies only,
and an import of registry.py from the World side would close an import cycle.
"""

ENV_EDGE_KINDS = ("env_prod", "env_cons", "env_req", "env_allow")  # keyed (boundary, variable)
ENV_VAR_KINDS = ("env_sens", "env_plain", "env_alias", "env_fallback")  # keyed (variable,)
