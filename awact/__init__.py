"""awact -- out-of-band GitHub Actions recovery substrate and triage swarm."""
from __future__ import annotations

from awact.engine import (
    ACTION_ALERT_ONLY,
    ACTION_HARDEN,
    ACTION_HEAL_WSL,
    ACTION_NONE,
    ACTION_REBOOT,
    DEFAULT_MODELS_NAME,
    DEFAULT_MODELS_URL,
    SWARM_ROLES,
    VERDICT_DEGRADED_SOFT,
    VERDICT_HEALTHY,
    VERDICT_RUNNER_OFFLINE,
    VERDICT_WEDGED_HARD,
    Decision,
    Policy,
    build_enrollment_plan,
    deterministic_role_fallback,
    evaluate_snapshot,
    render_watchdog_workflow,
    run_swarm_role,
    synthesize_swarm,
)

__version__ = "0.1.0"

__all__ = [
    "__version__",
    "ACTION_ALERT_ONLY",
    "ACTION_HARDEN",
    "ACTION_HEAL_WSL",
    "ACTION_NONE",
    "ACTION_REBOOT",
    "DEFAULT_MODELS_NAME",
    "DEFAULT_MODELS_URL",
    "SWARM_ROLES",
    "VERDICT_DEGRADED_SOFT",
    "VERDICT_HEALTHY",
    "VERDICT_RUNNER_OFFLINE",
    "VERDICT_WEDGED_HARD",
    "Decision",
    "Policy",
    "build_enrollment_plan",
    "deterministic_role_fallback",
    "evaluate_snapshot",
    "render_watchdog_workflow",
    "run_swarm_role",
    "synthesize_swarm",
]
