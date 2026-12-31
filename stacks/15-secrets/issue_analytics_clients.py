#!/usr/bin/env python3
"""Ensure OpenPanel project and write/read clients for an app environment (#233)."""
import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from formal.model.probes.analytics_events import ensure_analytics_clients  # noqa: E402

p = argparse.ArgumentParser()
p.add_argument("--app", required=True)
p.add_argument("--env", required=True, choices=("staging", "production"))
p.add_argument("--manifest", required=True, type=Path)
p.add_argument("--apply", action="store_true")
p.add_argument("--credentials-fd", type=int)
a = p.parse_args()
rc = ensure_analytics_clients(
    a.app, a.env, a.manifest, apply=a.apply, credentials_fd=a.credentials_fd
)
raise SystemExit(rc)
