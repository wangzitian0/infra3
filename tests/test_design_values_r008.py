"""R-008: which control surfaces the stacks give a route from outside that asks for sign-in."""

from __future__ import annotations

import re

from lib.repo_reading.hcl import load_hcl_file
from lib.ssot import load_facts
from tests.test_design_values import ROOT, design_value


def _asks_for_sign_in(file: str, application: str) -> bool:
    """The Access application has a policy that allows named people, and none that skips them."""
    [policies] = [
        str(body["policies"])
        for block in load_hcl_file(ROOT / file)["resource"]
        for kind, named in block.items()
        if "access_application" in kind
        for name, body in named.items()
        if name.strip('"') == application
    ]
    allows = re.search(r"""decision\W+allow\b""", policies) is not None and "email" in policies
    return allows and not re.search(r"\bbypass\b|\beveryone\b", policies)


def _surfaces_without_a_sign_in_route() -> list[str]:
    facts = load_facts()
    # Routes of stacks/00-foundation: an Access application for each key of local.access_apps.
    foundation = {
        name
        for block in load_hcl_file(ROOT / "stacks/00-foundation/locals.tf")["locals"]
        for key, value in block.items()
        if key.strip('"') == "access_apps"
        for name in (k.strip('"') for k in value)
    }
    # Routes of stacks/10-base: an opted-in public route gets one unless its access is public.
    opted_in = {str(route).split(":")[0] for route in facts["public_routes"]}
    signed_in = {
        name
        for group in ("shared", "apps")
        for name, spec in facts[group].items()
        if name in opted_in and spec.get("access") != "public"
    }
    if not _asks_for_sign_in("stacks/00-foundation/cloudflare.tf", "apps"):
        foundation = set()
    if not _asks_for_sign_in("stacks/10-base/cloudflare.tf", "browser_endpoints"):
        signed_in = set()
    served = {
        "Dokploy": "dokploy_prod" in foundation,
        "SigNoz": "otlp" in signed_in,
        "OpenPanel": "analytics" in signed_in,
        "Homer": "portal" in signed_in,
        "Prefect": "prefect" in signed_in,
        "ubuntu102 SSH": "ssh_bot" in foundation,
    }
    return sorted(name for name, routed in served.items() if not routed)


def test_the_control_surfaces_without_a_sign_in_route() -> None:
    assert len(_surfaces_without_a_sign_in_route()) == design_value(
        "control_surfaces_without_a_sign_in_route"
    ), _surfaces_without_a_sign_in_route()
