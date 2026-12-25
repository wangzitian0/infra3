"""Compatibility shim forwarding `lib.hygiene` to the locked `lib.engine.hygiene` module."""

from lib.engine.hygiene import (
    _COPY_MODULES,
    _SVC_MODULES,
    TAILSCALE_CGNAT_NET,
    cjk_file_stats,
    iter_ansible_tasks,
    main,
    run_all_hygiene,
    sync_skill_mirrors,
    validate_host_playbooks,
    validate_public_hygiene,
    validate_skill_mirrors,
    validate_workflows,
)

__all__ = [
    "TAILSCALE_CGNAT_NET",
    "_COPY_MODULES",
    "_SVC_MODULES",
    "cjk_file_stats",
    "iter_ansible_tasks",
    "main",
    "run_all_hygiene",
    "sync_skill_mirrors",
    "validate_host_playbooks",
    "validate_public_hygiene",
    "validate_skill_mirrors",
    "validate_workflows",
]

if __name__ == "__main__":
    raise SystemExit(main())
