"""Design values of R-013: what the code does about the offline copy of the password vaults."""

from __future__ import annotations

import subprocess
from pathlib import Path

from tests.test_design_values import BASH, ROOT, design_value


def test_the_vault_copy_is_stale_at_the_designed_age(tmp_path: Path) -> None:
    shown = subprocess.run(
        [BASH, str(ROOT / "scripts/storage_backup.sh"), "show-policy"],
        env={"PATH": str(tmp_path)},
        capture_output=True,
        text=True,
        check=True,
    ).stdout
    policy = dict(line.split("=") for line in shown.split())
    assert int(policy["OP_STALE_HOURS"]) == design_value("vault_copy_stale_alert_hours")
