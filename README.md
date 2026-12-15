# awact

Out-of-band GitHub Actions runner substrate for autonomous host recovery and cloud LLM triage.

When a host wedges (GPU VMBus uninterruptible D-state deadlock, kernel non-paged pool exhaustion,
full guest rootfs, or broken tunnels), local services and local LLMs are unreachable. `awact`
turns boot-on-start GitHub Actions runners plus off-box cloud jobs into an independent watchdog
and triage substrate with zero runtime dependencies outside the Python 3.10+ standard library.

## Quickstart

```bash
pip install -e .
awact --self-test
awact evaluate --input host-telemetry.json
awact enroll --platform linux-arm64 --endpoint edge-node-01 --repo-url https://github.com/org/repo
awact workflow --endpoint edge-node-01 --output .github/workflows/awact-watchdog.yml
```

## Subcommands

- `awact evaluate` -- deterministic, fail-closed escalation judge (`HEALTHY`, `DEGRADED_SOFT`,
  `WEDGED_HARD`, `RUNNER_OFFLINE`) with anti-boot-loop cooldowns.
- `awact triage` -- executes one specialist role (`diagnostics-analyst`, `root-cause-investigator`,
  `remediation-architect`) via an OpenAI-compatible cloud LLM endpoint (default GitHub Models)
  with deterministic offline fallback.
- `awact synthesize` -- merges verdicts and role reports into Markdown, deduplicated GitHub Issue
  payloads, and webhook alert summaries.
- `awact enroll` -- generates boot-on-start Windows Service or Linux `systemd` out-of-band runner
  enrollment specs (token from file/env only, never CLI argv).
- `awact workflow` -- renders a starter GitHub Actions out-of-band watchdog workflow.
- `awact doctor` -- checks `awact` and paired sibling bricks.

## License

Apache-2.0
