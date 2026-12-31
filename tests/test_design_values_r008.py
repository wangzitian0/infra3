"""R-008: which control surfaces the stacks give a route from outside that asks for sign-in."""

from __future__ import annotations

from formal.model.parsers import load_hcl_file
from lib.ssot import load_facts
from tests.test_design_values import ROOT, design_value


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
