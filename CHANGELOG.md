# Changelog

All notable changes to `awact` are documented in this file.

## [0.1.0] - 2026-12-15

### Added

- **engine**: zero-dependency Python 3.10+ stdlib deterministic out-of-band judge (`evaluate_snapshot`), fail-closed cooldown gating, off-box 3-role cloud triage swarm (`run_swarm_role`, `synthesize_swarm`) with deterministic offline fallback, boot-on-start runner enrollment planner (`build_enrollment_plan`), and standalone watchdog workflow renderer (`render_watchdog_workflow`).
- **cli**: `awact` command-line entrypoint (`evaluate`, `triage`, `synthesize`, `enroll`, `workflow`, `doctor`, `--self-test`).
- **tests & packaging**: unit test suite (`tests/test_awact.py`), publish-time moat guard (`scripts/check_moat_boundary.py`), generated `_doctor.py`, ecosystem manifests, and GitHub Actions sync/publish workflows.
