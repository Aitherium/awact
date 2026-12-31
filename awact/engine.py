"""Core deterministic judge, cloud LLM triage swarm, and enrollment planner for awact.

Pure Python 3.10+ stdlib by design: an out-of-band recovery tool must still run
when local runtimes, container engines, and local inference surfaces are wedged.
"""
from __future__ import annotations

import dataclasses
import datetime
import json
import math
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Dict, List, Optional, Sequence, Tuple

VERDICT_HEALTHY = "HEALTHY"
VERDICT_DEGRADED_SOFT = "DEGRADED_SOFT"
VERDICT_WEDGED_HARD = "WEDGED_HARD"
VERDICT_RUNNER_OFFLINE = "RUNNER_OFFLINE"

ACTION_NONE = "none"
ACTION_HARDEN = "harden-and-maintain"
ACTION_HEAL_WSL = "heal-wsl"
ACTION_REBOOT = "reboot-host"
ACTION_ALERT_ONLY = "alert-only"

DEFAULT_MODELS_URL = "https://models.github.ai/inference/v1/chat/completions"
DEFAULT_MODELS_NAME = "openai/gpt-4o-mini"

SWARM_ROLES: Dict[str, str] = {
    "diagnostics-analyst": (
        "You are the Diagnostics Analyst in an out-of-band GitHub Actions recovery "
        "swarm. Given host, guest, disk, kernel-pool, runner census, and HTTP health "
        "telemetry, identify every concrete anomaly with numbers and severity. Keep "
        "output under 180 words, bulleted, factual only."
    ),
    "root-cause-investigator": (
        "You are the Root-Cause Investigator in an out-of-band GitHub Actions recovery "
        "swarm. Correlate telemetry against known host fault classes: rootfs disk "
        "exhaustion (>=95%), kernel non-paged pool leak, stuck guest probe buildup, "
        "uninterruptible GPU VMBus D-state deadlocks, mesh drift, or runner self-update "
        "exit-0. Rank top 2 likely root causes with evidence. Under 180 words."
    ),
    "remediation-architect": (
        "You are the Remediation Architect in an out-of-band GitHub Actions recovery "
        "swarm. Propose the safest minimal recovery action (none, harden-and-maintain, "
        "heal-wsl, reboot-host, or code-fix PR) and exact post-action checks. Never "
        "recommend unguarded fleet-wide stops. Under 180 words."
    ),
}


@dataclasses.dataclass
class Policy:
    """Deterministic escalation thresholds and fail-closed safety rails."""

    disk_warn_pct: int = 92
    disk_critical_pct: int = 96
    ram_free_min_gb: float = 4.0
    commit_free_min_gb: float = 6.0
    min_reboot_gap_hours: float = 2.0
    dxg_ioctl_warn_count: int = 10
    load_warn_threshold: float = 40.0


@dataclasses.dataclass
class Decision:
    """Structured output of the deterministic out-of-band judge."""

    verdict: str
    severity: str
    recommended_action: str
    should_alert: bool
    should_swarm_triage: bool
    auto_action_allowed: bool
    reasons: List[str]
    evidence: Dict[str, Any]

    def to_dict(self) -> Dict[str, Any]:
        return dataclasses.asdict(self)


def _as_dict(val: Any) -> Dict[str, Any]:
    return val if isinstance(val, dict) else {}


def _as_float(val: Any, default: Optional[float] = None) -> Optional[float]:
    if val is None or val == "" or isinstance(val, bool):
        return default
    try:
        out = float(val)
    except (TypeError, ValueError):
        return default
    return out if math.isfinite(out) else default


def _as_int(val: Any, default: Optional[int] = None) -> Optional[int]:
    if val is None or val == "" or isinstance(val, bool):
        return default
    try:
        if isinstance(val, float) and not math.isfinite(val):
            return default
        return int(val)
    except (TypeError, ValueError):
        return default


def evaluate_snapshot(
    telemetry: Dict[str, Any],
    *,
    policy: Optional[Policy] = None,
    auto_heal_armed: bool = True,
    auto_reboot_armed: bool = False,
    explicit_reboot_confirmed: bool = False,
) -> Decision:
    """Judge endpoint telemetry and return a fail-closed recovery Decision."""
    if not isinstance(telemetry, dict):
        raise TypeError(f"telemetry must be a dict, got {type(telemetry).__name__}")
    pol = policy or Policy()
    hard_reasons: List[str] = []
    soft_reasons: List[str] = []

    runners = _as_dict(telemetry.get("runners"))
    host_runner_online = runners.get("host_online")
    if host_runner_online is None:
        host_runner_online = runners.get("windows_online")
    guest_runner_online = runners.get("guest_online")
    if guest_runner_online is None:
        guest_runner_online = runners.get("awnix_online")

    if host_runner_online is False:
        return Decision(
            verdict=VERDICT_RUNNER_OFFLINE,
            severity="critical",
            recommended_action=ACTION_ALERT_ONLY,
            should_alert=True,
            should_swarm_triage=True,
            auto_action_allowed=False,
            reasons=["Out-of-band host watchdog runner is offline"],
            evidence={"host": telemetry.get("host", "unknown"), "runners": runners},
        )

    pool_info = _as_dict(telemetry.get("kernel_pool") or telemetry.get("hkp001"))
    pool_rc = _as_int(pool_info.get("exit_code"))
    if pool_rc == 1 or bool(telemetry.get("kernel_pool_over_ceiling")):
        hard_reasons.append("Host kernel non-paged pool over ceiling (requires host reboot)")

    wedge_state = _as_dict(telemetry.get("wedge_state"))
    if bool(wedge_state.get("reboot_needed")):
        hard_reasons.append("Local wedge healer flagged reboot_needed=true")

    uptime_h = _as_float(telemetry.get("uptime_hours"))
    if uptime_h is not None and uptime_h < 0:
        uptime_h = None
    ram_free = _as_float(telemetry.get("ram_free_gb"))
    commit_free = _as_float(telemetry.get("commit_free_gb"))
    if ram_free is not None and ram_free < pol.ram_free_min_gb:
        soft_reasons.append(f"Host RAM critically low ({ram_free:.1f} GB free)")
    if commit_free is not None and commit_free < pol.commit_free_min_gb:
        hard_reasons.append(f"Host commit charge critically low ({commit_free:.1f} GB free)")

    services = _as_dict(telemetry.get("services"))
    spine_ok = services.get("spine_8150_ok")
    gw_ok = services.get("gateway_8182_ok")
    gen_ok = services.get("genesis_8001_ok")
    wsl_svc = str(_as_dict(telemetry.get("wsl_service")).get("state") or "").lower()

    if wsl_svc and wsl_svc != "running":
        soft_reasons.append(f"WslService is {wsl_svc}")
    if spine_ok is False:
        soft_reasons.append("Primary scheduler :8150/health did not answer 200")
    if gw_ok is False:
        soft_reasons.append("Gateway :8182/health did not answer 200")
    if gen_ok is False:
        soft_reasons.append("Core API :8001/health did not answer 200")
    if guest_runner_online is False:
        soft_reasons.append("In-guest Actions runner is offline")

    rootfs_pct = _as_int(telemetry.get("wsl_rootfs_used_pct"))
    if rootfs_pct is None:
        rootfs_pct = _as_int(telemetry.get("rootfs_used_pct"))
    if rootfs_pct is not None and rootfs_pct >= pol.disk_critical_pct:
        soft_reasons.append(f"Guest rootfs critically full ({rootfs_pct}%)")
    elif rootfs_pct is not None and rootfs_pct >= pol.disk_warn_pct:
        soft_reasons.append(f"Guest rootfs high usage ({rootfs_pct}%)")

    dxg_dstate = _as_int(telemetry.get("dxg_dstate_count"), 0) or 0
    if dxg_dstate >= 1:
        hard_reasons.append(
            f"GPU VMBus deadlocked in uninterruptible D-state "
            f"({dxg_dstate} dxgvmb_send_sync_msg process(es); requires host reboot)"
        )

    dxg_errs = _as_int(telemetry.get("dxg_ioctl_error_count"), 0) or 0
    if dxg_errs >= pol.dxg_ioctl_warn_count:
        soft_reasons.append(f"GPU ioctl error storm detected ({dxg_errs} recent lines)")

    load_1m = _as_float(telemetry.get("wsl_load_1m"))
    if load_1m is None:
        load_1m = _as_float(telemetry.get("load_1m"))
    if load_1m is not None and load_1m >= pol.load_warn_threshold:
        soft_reasons.append(f"Host/guest load average elevated ({load_1m:.1f})")

    reasons = hard_reasons + soft_reasons
    evidence = {
        "host": telemetry.get("host", "unknown"),
        "uptime_hours": uptime_h,
        "ram_free_gb": ram_free,
        "commit_free_gb": commit_free,
        "kernel_pool_rc": pool_rc,
        "dxg_dstate_count": dxg_dstate,
        "rootfs_used_pct": rootfs_pct,
        "services": services,
        "runners": runners,
    }

    if hard_reasons:
        # Fail-closed cooldown: unknown uptime must never authorize an unattended reboot.
        cooldown_ok = uptime_h is not None and uptime_h >= pol.min_reboot_gap_hours
        can_reboot = bool(explicit_reboot_confirmed or (auto_reboot_armed and cooldown_ok))
        if not cooldown_ok and auto_reboot_armed and not explicit_reboot_confirmed:
            if uptime_h is None:
                reasons.append(
                    "Auto-reboot suppressed by cooldown (host uptime unknown; fail-closed)"
                )
            else:
                reasons.append(
                    f"Auto-reboot suppressed by cooldown (uptime {uptime_h:.2f}h < "
                    f"{pol.min_reboot_gap_hours:.1f}h)"
                )
        return Decision(
            verdict=VERDICT_WEDGED_HARD,
            severity="critical",
            recommended_action=ACTION_REBOOT,
            should_alert=True,
            should_swarm_triage=True,
            auto_action_allowed=can_reboot,
            reasons=reasons,
            evidence=evidence,
        )

    if soft_reasons:
        core_down = (
            spine_ok is False
            or gw_ok is False
            or gen_ok is False
            or guest_runner_online is False
            or (wsl_svc and wsl_svc != "running")
        )
        action = ACTION_HEAL_WSL if core_down else ACTION_HARDEN
        severity = (
            "high" if (core_down or (rootfs_pct or 0) >= pol.disk_critical_pct) else "warn"
        )
        return Decision(
            verdict=VERDICT_DEGRADED_SOFT,
            severity=severity,
            recommended_action=action,
            should_alert=True,
            should_swarm_triage=True,
            auto_action_allowed=bool(auto_heal_armed),
            reasons=reasons,
            evidence=evidence,
        )

    return Decision(
        verdict=VERDICT_HEALTHY,
        severity="ok",
        recommended_action=ACTION_NONE,
        should_alert=False,
        should_swarm_triage=False,
        auto_action_allowed=False,
        reasons=["All probed host, guest, disk, kernel-pool, and service checks healthy"],
        evidence=evidence,
    )


def _call_cloud_llm(
    *,
    system_prompt: str,
    user_prompt: str,
    token: str,
    model: str = DEFAULT_MODELS_NAME,
    endpoint: str = DEFAULT_MODELS_URL,
    timeout_s: int = 35,
) -> Tuple[bool, str]:
    """Call an OpenAI-compatible cloud LLM endpoint (default: GitHub Models)."""
    if not token:
        return False, "no token provided for cloud LLM triage"
    parsed = urllib.parse.urlparse(endpoint or "")
    if parsed.scheme.lower() not in ("http", "https") or not parsed.hostname:
        return False, f"invalid cloud LLM endpoint URL: {endpoint!r}"
    payload = {
        "model": model,
        "temperature": 0.1,
        "max_tokens": 450,
        "messages": [
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": user_prompt},
        ],
    }
    req = urllib.request.Request(
        endpoint,
        data=json.dumps(payload).encode("utf-8"),
        headers={
            "Authorization": f"Bearer {token}",
            "Content-Type": "application/json",
            "Accept": "application/json",
            "User-Agent": "awact-out-of-band-substrate",
        },
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout_s) as resp:
            body = json.loads(resp.read().decode("utf-8", errors="replace"))
        choices = body.get("choices") if isinstance(body, dict) else None
        if isinstance(choices, list) and choices and isinstance(choices[0], dict):
            msg = (choices[0].get("message") or {}).get("content") or ""
            if isinstance(msg, str) and msg.strip():
                return True, msg.strip()
        return False, "empty response from cloud LLM endpoint"
    except (
        urllib.error.URLError,
        urllib.error.HTTPError,
        TimeoutError,
        ValueError,
        OSError,
    ) as exc:
        return False, f"cloud LLM call unavailable ({exc})"


def deterministic_role_fallback(role: str, telemetry: Dict[str, Any], decision: Decision) -> str:
    """Produce a factual offline fallback when cloud LLM inference is unavailable."""
    reasons_md = "\n".join(f"- {r}" for r in decision.reasons) or "- None"
    if role == "diagnostics-analyst":
        return (
            f"Verdict: `{decision.verdict}` (`{decision.severity}`).\n"
            f"Observed signals:\n{reasons_md}"
        )
    if role == "root-cause-investigator":
        ev = decision.evidence
        return (
            f"Primary correlated fault domain for `{ev.get('host', 'unknown')}`: "
            f"`{decision.verdict}` (kernel_pool_rc={ev.get('kernel_pool_rc')}, "
            f"dxg_dstate={ev.get('dxg_dstate_count')}, "
            f"rootfs_pct={ev.get('rootfs_used_pct')}, "
            f"uptime_h={ev.get('uptime_hours')}).\n{reasons_md}"
        )
    return (
        f"Recommended action: `{decision.recommended_action}` "
        f"(auto_allowed=`{decision.auto_action_allowed}`).\n"
        "Verify post-action via out-of-band runner diagnostics and confirm "
        "host/guest runners online plus HTTP 200 on core health endpoints."
    )


def run_swarm_role(
    role: str,
    telemetry: Dict[str, Any],
    decision: Decision,
    *,
    token: str = "",
    model: str = DEFAULT_MODELS_NAME,
    endpoint: str = DEFAULT_MODELS_URL,
) -> Dict[str, Any]:
    """Execute one specialist role in an off-box GitHub Actions triage swarm."""
    if role not in SWARM_ROLES:
        raise ValueError(f"unknown swarm role: {role!r}")
    compact_input = {
        "decision": decision.to_dict(),
        "telemetry": {
            k: v
            for k, v in telemetry.items()
            if k not in ("raw_logs", "wedge_heal_log_tail")
        },
        "log_excerpt": str(telemetry.get("wedge_heal_log_tail") or "")[-1200:],
    }
    ok, content = _call_cloud_llm(
        system_prompt=SWARM_ROLES[role],
        user_prompt=json.dumps(compact_input, indent=2),
        token=token,
        model=model,
        endpoint=endpoint,
    )
    source = f"cloud-llm:{model}" if ok else "deterministic-fallback"
    text = content if ok else deterministic_role_fallback(role, telemetry, decision)
    return {
        "role": role,
        "source": source,
        "llm_ok": ok,
        "llm_note": "" if ok else content,
        "analysis": text,
        "timestamp_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
    }


def synthesize_swarm(
    decision: Decision,
    role_reports: Sequence[Dict[str, Any]],
    *,
    run_url: str = "",
) -> Dict[str, Any]:
    """Merge deterministic verdict and role reports into Issue + Discord outputs."""
    host = decision.evidence.get("host", "unknown")
    title = f"[awact/{decision.verdict.lower()}] {host}: {decision.recommended_action}"
    lines = [
        f"## awact Out-of-Band Recovery Report -- `{decision.verdict}`",
        f"- **Host:** `{host}` | **Severity:** `{decision.severity}` | "
        f"**Recommended Action:** `{decision.recommended_action}` "
        f"(auto-allowed: `{decision.auto_action_allowed}`)",
    ]
    if run_url:
        lines.append(f"- **Run:** {run_url}")
    lines.append("\n### Deterministic Findings")
    for reason in decision.reasons:
        lines.append(f"- {reason}")
    if role_reports:
        lines.append("\n### Off-Box Triage Swarm Reports")
        for rep in role_reports:
            lines.append(
                f"\n#### `{rep.get('role', 'agent')}` ({rep.get('source', 'unknown')})\n"
                f"{rep.get('analysis', '').strip()}"
            )
    marker = f"awact-incident-marker:host={host}"
    lines.append(f"\n<!-- {marker} -->")
    markdown = "\n".join(lines)

    discord_summary = (
        f"**[awact Out-of-Band Watchdog]** `{host}` -> `{decision.verdict}` "
        f"(`{decision.severity}`)\n"
        f"Action: `{decision.recommended_action}` | "
        + "; ".join(decision.reasons[:3])
    )
    if run_url:
        discord_summary += f"\nRun: {run_url}"

    return {
        "issue_title": title,
        "issue_marker": marker,
        "markdown": markdown,
        "discord_content": discord_summary[:1900],
        "decision": decision.to_dict(),
    }


def _clean_endpoint_name(endpoint_name: str) -> str:
    clean = "".join(
        ch if (ch.isalnum() or ch in "-_") else "-"
        for ch in endpoint_name.strip().lower()
    ).strip("-_")
    if not clean or not any(ch.isalnum() for ch in clean):
        raise ValueError("endpoint_name must contain at least one alphanumeric character")
    return clean


def build_enrollment_plan(
    platform_kind: str,
    endpoint_name: str,
    repo_url: str,
) -> Dict[str, Any]:
    """Generate a boot-on-start out-of-band Actions runner enrollment spec."""
    clean_name = _clean_endpoint_name(endpoint_name)
    parsed_repo = urllib.parse.urlparse((repo_url or "").strip())
    if parsed_repo.scheme.lower() not in ("http", "https") or not parsed_repo.hostname:
        raise ValueError(f"repo_url must be an http(s) URL, got {repo_url!r}")
    labels = f"awact-watchdog,{clean_name}"
    if platform_kind == "windows-service":
        return {
            "platform": platform_kind,
            "endpoint": clean_name,
            "runner_name": f"watchdog-{clean_name}",
            "labels": labels,
            "service_contract": (
                "Windows Service (start= delayed-auto, "
                "sc failure reset= 86400 actions= restart/15000/restart/30000/restart/60000)"
            ),
            "token_transport": "0600 token file -> ACTIONS_RUNNER_INPUT_TOKEN env (never argv)",
            "repo_url": repo_url.strip(),
        }
    if platform_kind in ("linux-systemd", "linux-arm64"):
        arch = "arm64" if platform_kind == "linux-arm64" else "x64"
        return {
            "platform": platform_kind,
            "endpoint": clean_name,
            "arch": arch,
            "runner_name": f"watchdog-{clean_name}",
            "labels": labels,
            "service_contract": (
                "systemd unit (After=network-online.target, Restart=always, "
                "RestartSec=15, KillMode=control-group)"
            ),
            "token_transport": "0600 token file -> ACTIONS_RUNNER_INPUT_TOKEN env (never argv)",
            "repo_url": repo_url.strip(),
        }
    raise ValueError(f"unsupported platform_kind: {platform_kind!r}")


def render_watchdog_workflow(
    endpoint_name: str,
    *,
    cron: str = "11,41 * * * *",
    cloud_runner: str = "ubuntu-latest",
) -> str:
    """Render a standalone GitHub Actions out-of-band watchdog & triage workflow."""
    clean = _clean_endpoint_name(endpoint_name)
    if not cron or any(c in cron for c in ('\r', '\n', '"', "'")):
        raise ValueError(f"invalid cron expression: {cron!r}")
    if not cloud_runner or not all(ch.isalnum() or ch in "-_." for ch in cloud_runner):
        raise ValueError(f"invalid cloud_runner label: {cloud_runner!r}")
    return (
        f"name: awact Watchdog ({clean})\n\n"
        "on:\n"
        "  schedule:\n"
        f'    - cron: "{cron}"\n'
        "  workflow_dispatch:\n\n"
        "permissions:\n"
        "  contents: read\n"
        "  issues: write\n"
        "  models: read\n\n"
        "concurrency:\n"
        f"  group: awact-watchdog-{clean}-${{{{ github.event_name }}}}-${{{{ github.ref }}}}\n"
        "  cancel-in-progress: false\n\n"
        "jobs:\n"
        "  triage:\n"
        f"    runs-on: {cloud_runner}\n"
        "    steps:\n"
        "      - uses: actions/checkout@v4\n"
        "      - name: Verify awact self-test\n"
        "        run: python3 -m awact.cli --self-test\n"
    )
