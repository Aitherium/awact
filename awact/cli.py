"""CLI entrypoint for awact."""
from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

from awact import __version__
from awact.engine import (
    ACTION_HARDEN,
    ACTION_REBOOT,
    DEFAULT_MODELS_NAME,
    DEFAULT_MODELS_URL,
    SWARM_ROLES,
    VERDICT_DEGRADED_SOFT,
    VERDICT_HEALTHY,
    VERDICT_RUNNER_OFFLINE,
    VERDICT_WEDGED_HARD,
    Decision,
    build_enrollment_plan,
    evaluate_snapshot,
    render_watchdog_workflow,
    run_swarm_role,
    synthesize_swarm,
)

EXIT_OK = 0
EXIT_FAIL = 1
EXIT_DEAD = 2


def _load_json(path: str) -> Dict[str, Any]:
    raw = Path(path).read_text(encoding="utf-8")
    data = json.loads(raw)
    if not isinstance(data, dict):
        raise ValueError(f"expected JSON object in {path}")
    return data


def _self_test() -> int:
    checks: List[Tuple[str, bool]] = []

    healthy = evaluate_snapshot(
        {
            "host": "edge-01",
            "uptime_hours": 12.0,
            "ram_free_gb": 32.0,
            "commit_free_gb": 40.0,
            "kernel_pool": {"exit_code": 0},
            "wsl_service": {"state": "Running"},
            "rootfs_used_pct": 60,
            "dxg_dstate_count": 0,
            "services": {
                "spine_8150_ok": True,
                "gateway_8182_ok": True,
                "genesis_8001_ok": True,
            },
            "runners": {"host_online": True, "guest_online": True},
        }
    )
    checks.append(("healthy -> HEALTHY", healthy.verdict == VERDICT_HEALTHY))

    disk = evaluate_snapshot(
        {
            "host": "edge-01",
            "uptime_hours": 15.0,
            "rootfs_used_pct": 98,
            "runners": {"host_online": True, "guest_online": True},
        }
    )
    checks.append(
        (
            "rootfs 98% -> DEGRADED_SOFT/harden",
            disk.verdict == VERDICT_DEGRADED_SOFT and disk.recommended_action == ACTION_HARDEN,
        )
    )

    gpu_wedge = evaluate_snapshot(
        {
            "host": "edge-01",
            "uptime_hours": 20.0,
            "dxg_dstate_count": 4,
            "services": {"spine_8150_ok": True, "gateway_8182_ok": True},
            "runners": {"host_online": True, "guest_online": True},
        },
        auto_reboot_armed=False,
    )
    checks.append(
        (
            "dxgvmb D-state -> WEDGED_HARD fail-closed",
            gpu_wedge.verdict == VERDICT_WEDGED_HARD
            and gpu_wedge.recommended_action == ACTION_REBOOT
            and gpu_wedge.auto_action_allowed is False,
        )
    )

    cooldown = evaluate_snapshot(
        {
            "host": "edge-01",
            "uptime_hours": 0.4,
            "kernel_pool": {"exit_code": 1},
            "runners": {"host_online": True, "guest_online": False},
        },
        auto_reboot_armed=True,
    )
    checks.append(("cooldown suppresses auto-reboot", cooldown.auto_action_allowed is False))

    offline = evaluate_snapshot({"host": "edge-01", "runners": {"host_online": False}})
    checks.append(
        ("host runner offline -> RUNNER_OFFLINE", offline.verdict == VERDICT_RUNNER_OFFLINE)
    )

    rep = run_swarm_role("diagnostics-analyst", {"host": "edge-01"}, gpu_wedge, token="")
    syn = synthesize_swarm(gpu_wedge, [rep], run_url="https://example.invalid/run/1")
    checks.append(
        (
            "swarm fallback + synthesis",
            rep["source"] == "deterministic-fallback"
            and "awact-incident-marker:host=edge-01" in syn["markdown"],
        )
    )

    plan = build_enrollment_plan("linux-arm64", "edge-arm", "https://github.com/org/repo")
    wf = render_watchdog_workflow("edge-arm")
    checks.append(
        (
            "enrollment + workflow render",
            plan["labels"] == "awact-watchdog,edge-arm" and "awact-watchdog-edge-arm" in wf,
        )
    )

    for name, ok in checks:
        print(f"{'ok  ' if ok else 'FAIL'} {name}")
    return EXIT_OK if all(ok for _, ok in checks) else EXIT_FAIL


def _run_doctor() -> int:
    try:
        from awact import _doctor
    except ImportError:
        print("awact doctor unavailable", file=sys.stderr)
        return EXIT_DEAD
    return int(_doctor.main([]))


def main(argv: Optional[Sequence[str]] = None) -> int:
    ap = argparse.ArgumentParser(
        prog="awact",
        description="Out-of-band GitHub Actions recovery substrate and cloud triage swarm.",
    )
    ap.add_argument("--version", action="version", version=f"awact {__version__}")
    ap.add_argument("--self-test", action="store_true", help="Run built-in self-test")
    sub = ap.add_subparsers(dest="cmd")

    p_eval = sub.add_parser("evaluate", help="Evaluate telemetry JSON into a recovery decision")
    p_eval.add_argument("--input", required=True, help="Telemetry JSON path")
    p_eval.add_argument("--output", default="", help="Optional decision JSON output path")
    p_eval.add_argument("--auto-heal", action="store_true", default=False)
    p_eval.add_argument("--auto-reboot", action="store_true", default=False)
    p_eval.add_argument("--explicit-reboot", action="store_true", default=False)

    p_tr = sub.add_parser("triage", help="Run one off-box triage swarm role")
    p_tr.add_argument("--role", required=True, choices=sorted(SWARM_ROLES))
    p_tr.add_argument("--telemetry", required=True)
    p_tr.add_argument("--decision", required=True)
    p_tr.add_argument("--output", required=True)
    p_tr.add_argument("--model", default=os.getenv("AWACT_MODEL", DEFAULT_MODELS_NAME))
    p_tr.add_argument("--endpoint", default=os.getenv("AWACT_LLM_URL", DEFAULT_MODELS_URL))

    p_syn = sub.add_parser("synthesize", help="Synthesize role reports into incident artifacts")
    p_syn.add_argument("--decision", required=True)
    p_syn.add_argument("--reports-dir", required=True)
    p_syn.add_argument("--run-url", default="")
    p_syn.add_argument("--output", required=True)

    p_enr = sub.add_parser("enroll", help="Print boot-on-start runner enrollment plan")
    p_enr.add_argument(
        "--platform", required=True, choices=("windows-service", "linux-systemd", "linux-arm64")
    )
    p_enr.add_argument("--endpoint", required=True)
    p_enr.add_argument("--repo-url", default="https://github.com/Aitherium/AitherOS")

    p_wf = sub.add_parser("workflow", help="Render standalone GitHub Actions watchdog workflow")
    p_wf.add_argument("--endpoint", required=True)
    p_wf.add_argument("--cron", default="11,41 * * * *")
    p_wf.add_argument("--cloud-runner", default="ubuntu-latest")
    p_wf.add_argument("--output", default="")

    sub.add_parser("doctor", help="Inspect awact and sibling brick availability")

    args = ap.parse_args(argv)
    if args.self_test:
        return _self_test()
    if not args.cmd:
        ap.print_help()
        return EXIT_DEAD
    if args.cmd == "doctor":
        return _run_doctor()

    try:
        if args.cmd == "evaluate":
            tel = _load_json(args.input)
            dec = evaluate_snapshot(
                tel,
                auto_heal_armed=args.auto_heal,
                auto_reboot_armed=args.auto_reboot,
                explicit_reboot_confirmed=args.explicit_reboot,
            )
            rendered = json.dumps(dec.to_dict(), indent=2)
            if args.output:
                out_p = Path(args.output)
                out_p.parent.mkdir(parents=True, exist_ok=True)
                out_p.write_text(rendered + "\n", encoding="utf-8")
            print(rendered)
            return EXIT_OK

        if args.cmd == "triage":
            tel = _load_json(args.telemetry)
            dec = Decision(**_load_json(args.decision))
            token = os.getenv("AWACT_TOKEN") or os.getenv("GITHUB_TOKEN") or ""
            rep = run_swarm_role(
                args.role, tel, dec, token=token, model=args.model, endpoint=args.endpoint
            )
            out_p = Path(args.output)
            out_p.parent.mkdir(parents=True, exist_ok=True)
            out_p.write_text(json.dumps(rep, indent=2) + "\n", encoding="utf-8")
            print(json.dumps(rep, indent=2))
            return EXIT_OK

        if args.cmd == "synthesize":
            dec = Decision(**_load_json(args.decision))
            reports: List[Dict[str, Any]] = []
            rdir = Path(args.reports_dir)
            if rdir.is_dir():
                for fp in sorted(rdir.rglob("*.json")):
                    try:
                        reports.append(_load_json(str(fp)))
                    except (OSError, ValueError):
                        continue
            out = synthesize_swarm(dec, reports, run_url=args.run_url)
            out_p = Path(args.output)
            out_p.parent.mkdir(parents=True, exist_ok=True)
            out_p.write_text(json.dumps(out, indent=2) + "\n", encoding="utf-8")
            print(out["markdown"])
            return EXIT_OK

        if args.cmd == "enroll":
            plan = build_enrollment_plan(args.platform, args.endpoint, args.repo_url)
            print(json.dumps(plan, indent=2))
            return EXIT_OK

        if args.cmd == "workflow":
            wf = render_watchdog_workflow(
                args.endpoint, cron=args.cron, cloud_runner=args.cloud_runner
            )
            if args.output:
                out_p = Path(args.output)
                out_p.parent.mkdir(parents=True, exist_ok=True)
                out_p.write_text(wf, encoding="utf-8")
            else:
                print(wf, end="")
            return EXIT_OK
    except (OSError, ValueError, TypeError, KeyError) as exc:
        print(f"awact error: {exc}", file=sys.stderr)
        return EXIT_DEAD
    return EXIT_DEAD


if __name__ == "__main__":
    sys.exit(main())
