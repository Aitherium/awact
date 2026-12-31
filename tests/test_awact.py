"""Unit tests for the standalone awact brick."""
from __future__ import annotations

import json
import sys
from pathlib import Path
from unittest import mock

PKG_ROOT = Path(__file__).resolve().parents[1]
if str(PKG_ROOT) not in sys.path:
    sys.path.insert(0, str(PKG_ROOT))

import awact  # noqa: E402
from awact import cli  # noqa: E402


def test_healthy_snapshot_returns_no_action() -> None:
    dec = awact.evaluate_snapshot(
        {
            "host": "edge-01",
            "uptime_hours": 14.0,
            "ram_free_gb": 48.0,
            "commit_free_gb": 55.0,
            "kernel_pool": {"exit_code": 0},
            "wsl_service": {"state": "Running"},
            "rootfs_used_pct": 62,
            "dxg_dstate_count": 0,
            "services": {"spine_8150_ok": True, "gateway_8182_ok": True},
            "runners": {"host_online": True, "guest_online": True},
        }
    )
    assert dec.verdict == awact.VERDICT_HEALTHY
    assert dec.recommended_action == awact.ACTION_NONE
    assert dec.should_alert is False
    assert dec.should_swarm_triage is False


def test_rootfs_full_triggers_harden() -> None:
    dec = awact.evaluate_snapshot(
        {
            "host": "edge-01",
            "uptime_hours": 22.0,
            "rootfs_used_pct": 99,
            "services": {"spine_8150_ok": True, "gateway_8182_ok": True},
            "runners": {"host_online": True, "guest_online": True},
        },
        auto_heal_armed=True,
    )
    assert dec.verdict == awact.VERDICT_DEGRADED_SOFT
    assert dec.recommended_action == awact.ACTION_HARDEN
    assert dec.auto_action_allowed is True


def test_gpu_vmbus_dstate_deadlock_requires_reboot() -> None:
    dec = awact.evaluate_snapshot(
        {
            "host": "edge-01",
            "uptime_hours": 18.0,
            "dxg_dstate_count": 8,
            "services": {"spine_8150_ok": True, "gateway_8182_ok": True},
            "runners": {"host_online": True, "guest_online": True},
        },
        auto_reboot_armed=False,
    )
    assert dec.verdict == awact.VERDICT_WEDGED_HARD
    assert dec.recommended_action == awact.ACTION_REBOOT
    assert dec.auto_action_allowed is False
    assert any("dxgvmb_send_sync_msg" in r for r in dec.reasons)

    armed = awact.evaluate_snapshot(
        {
            "host": "edge-01",
            "uptime_hours": 18.0,
            "dxg_dstate_count": 2,
            "runners": {"host_online": True},
        },
        auto_reboot_armed=True,
    )
    assert armed.auto_action_allowed is True


def test_reboot_cooldown_prevents_boot_loop() -> None:
    dec = awact.evaluate_snapshot(
        {
            "host": "edge-01",
            "uptime_hours": 0.4,
            "kernel_pool": {"exit_code": 1},
            "runners": {"host_online": True, "guest_online": False},
        },
        auto_reboot_armed=True,
    )
    assert dec.verdict == awact.VERDICT_WEDGED_HARD
    assert dec.auto_action_allowed is False
    assert any("cooldown" in r.lower() for r in dec.reasons)


def test_core_service_down_triggers_heal() -> None:
    dec = awact.evaluate_snapshot(
        {
            "host": "edge-01",
            "uptime_hours": 6.0,
            "services": {"spine_8150_ok": False, "gateway_8182_ok": False},
            "runners": {"host_online": True, "guest_online": False},
        }
    )
    assert dec.verdict == awact.VERDICT_DEGRADED_SOFT
    assert dec.recommended_action == awact.ACTION_HEAL_WSL


def test_host_runner_offline_triggers_swarm_triage() -> None:
    dec = awact.evaluate_snapshot({"host": "edge-01", "runners": {"host_online": False}})
    assert dec.verdict == awact.VERDICT_RUNNER_OFFLINE
    assert dec.recommended_action == awact.ACTION_ALERT_ONLY
    assert dec.should_swarm_triage is True


def test_swarm_fallback_and_cloud_llm_mock() -> None:
    tel = {"host": "edge-01", "dxg_dstate_count": 3, "runners": {"host_online": True}}
    dec = awact.evaluate_snapshot(tel)

    offline_rep = awact.run_swarm_role("diagnostics-analyst", tel, dec, token="")
    assert offline_rep["source"] == "deterministic-fallback"
    assert offline_rep["llm_ok"] is False

    fake_bytes = json.dumps(
        {"choices": [{"message": {"content": "- Root cause: GPU VMBus D-state"}}]}
    ).encode("utf-8")

    class _FakeResp:
        def read(self) -> bytes:
            return fake_bytes

        def __enter__(self) -> "_FakeResp":
            return self

        def __exit__(self, *args: object) -> None:
            return None

    with mock.patch("urllib.request.urlopen", return_value=_FakeResp()):
        online_rep = awact.run_swarm_role(
            "root-cause-investigator", tel, dec, token="tok_test"
        )
    assert online_rep["llm_ok"] is True
    assert online_rep["source"].startswith("cloud-llm:")

    syn = awact.synthesize_swarm(dec, [offline_rep, online_rep], run_url="https://example.invalid")
    assert syn["issue_marker"] == "awact-incident-marker:host=edge-01"
    assert "Off-Box Triage Swarm Reports" in syn["markdown"]


def test_enrollment_and_workflow_renderer() -> None:
    win = awact.build_enrollment_plan("windows-service", "Workstation_01", "https://github.com/o/r")
    assert win["labels"] == "awact-watchdog,workstation_01"

    arm = awact.build_enrollment_plan("linux-arm64", "Edge Spark", "https://github.com/o/r")
    assert arm["arch"] == "arm64"
    assert arm["labels"] == "awact-watchdog,edge-spark"

    wf = awact.render_watchdog_workflow("edge-spark")
    assert "awact-watchdog-edge-spark" in wf
    assert "python3 -m awact.cli --self-test" in wf


def test_cli_roundtrip_and_self_test(tmp_path: Path) -> None:
    tel_path = tmp_path / "tel.json"
    dec_path = tmp_path / "dec.json"
    rep_dir = tmp_path / "reports"
    rep_dir.mkdir()
    syn_path = tmp_path / "syn.json"

    tel_path.write_text(
        json.dumps({"host": "edge-01", "rootfs_used_pct": 97, "runners": {"host_online": True}}),
        encoding="utf-8",
    )
    assert cli.main(["evaluate", "--input", str(tel_path), "--output", str(dec_path)]) == 0
    assert (
        cli.main(
            [
                "triage",
                "--role",
                "diagnostics-analyst",
                "--telemetry",
                str(tel_path),
                "--decision",
                str(dec_path),
                "--output",
                str(rep_dir / "diag.json"),
            ]
        )
        == 0
    )
    assert (
        cli.main(
            [
                "synthesize",
                "--decision",
                str(dec_path),
                "--reports-dir",
                str(rep_dir),
                "--output",
                str(syn_path),
            ]
        )
        == 0
    )
    syn = json.loads(syn_path.read_text(encoding="utf-8"))
    assert syn["decision"]["verdict"] == awact.VERDICT_DEGRADED_SOFT
    assert cli.main(["--self-test"]) == 0


def test_missing_uptime_fails_closed_for_auto_reboot() -> None:
    dec = awact.evaluate_snapshot(
        {"host": "edge-01", "dxg_dstate_count": 2, "runners": {"host_online": True}},
        auto_reboot_armed=True,
    )
    assert dec.verdict == awact.VERDICT_WEDGED_HARD
    assert dec.auto_action_allowed is False
    assert any("uptime unknown" in r.lower() for r in dec.reasons)

    # Explicit human confirmation still overrides unknown-uptime cooldown
    confirmed = awact.evaluate_snapshot(
        {"host": "edge-01", "dxg_dstate_count": 2, "runners": {"host_online": True}},
        auto_reboot_armed=False,
        explicit_reboot_confirmed=True,
    )
    assert confirmed.auto_action_allowed is True


def test_genesis_down_triggers_heal_wsl_and_ignores_bool_or_nan_metrics() -> None:
    dec = awact.evaluate_snapshot(
        {
            "host": "edge-01",
            "uptime_hours": float("nan"),
            "kernel_pool": {"exit_code": True},
            "services": {"genesis_8001_ok": False},
            "runners": {"host_online": True},
        }
    )
    assert dec.verdict == awact.VERDICT_DEGRADED_SOFT
    assert dec.recommended_action == awact.ACTION_HEAL_WSL
    assert dec.severity == "high"
    assert dec.evidence["kernel_pool_rc"] is None
    assert dec.evidence["uptime_hours"] is None


def test_enrollment_and_workflow_reject_injection_and_bad_names() -> None:
    import pytest

    with pytest.raises(ValueError, match="alphanumeric"):
        awact.build_enrollment_plan("linux-systemd", "___", "https://github.com/o/r")
    with pytest.raises(ValueError, match="http"):
        awact.build_enrollment_plan("linux-systemd", "edge-1", "file:///etc/passwd")
    with pytest.raises(ValueError, match="cron"):
        awact.render_watchdog_workflow("edge-1", cron='0 * * * *"\n  injected: true')
    with pytest.raises(ValueError, match="cloud_runner"):
        awact.render_watchdog_workflow("edge-1", cloud_runner="ubuntu-latest\n    env: {}")


def test_cli_creates_nested_output_parent_dirs(tmp_path: Path) -> None:
    tel_path = tmp_path / "tel.json"
    tel_path.write_text(
        json.dumps({"host": "e1", "runners": {"host_online": True}}), encoding="utf-8"
    )
    nested = tmp_path / "a" / "b" / "dec.json"
    assert cli.main(["evaluate", "--input", str(tel_path), "--output", str(nested)]) == 0
    assert nested.is_file()
