"""Import all pure non-Z3 repository conformance checks so they register with verify.py."""

from lib.formal.checks import (  # noqa: F401
    capacity_secrets,
    operations,
    rescue_net,
    sovereignty,
)
