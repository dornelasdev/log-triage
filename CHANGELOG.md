# Changelog

## v1.2.0

Log Triage adds SSH context and source-line evidence to help analysts review what triggered an alert.

### Detection and Parsing

- Set the source year and IANA timezone for legacy syslog with `--source-year` and `--source-timezone`. Defaults remain the current local year and `Europe/Lisbon`. ISO timestamps retain their explicit offsets.
- Parse SSH PAM failure summaries and reconcile them with explicit failures. Nearby summaries missing a PID use the largest reported count for the same host, account, and source IP. This can undercount separate sessions when PIDs are absent.
- Trace alerts back to the original input with one-based line numbers and per-line attempt contributions. Overlapping PAM summaries can appear as evidence with zero credited attempts.
- Export supported SSH pre-auth disconnects as context with zero contribution to failed-attempt totals.
- Flag an observed SSH password login within five minutes of a qualifying failure burst on the same host, account, and source IP. The alert links to the accepted login and the deduplicated failure evidence.

### Upgrade Notes

- Development setup now uses `uv` and the committed dependency lock. Use `uv sync --locked` to set up the environment and `uv run --locked pytest` for tests.
- The `triage.py` entry point, existing CLI flags, and default brute-force threshold of five attempts in 60 seconds are retained. The existing JSON report keeps its `detections` list, which can now contain both alert rules. Consumers should check each alert's `rule`.
- Parsed CSV adds `failure_count` and `line_number`. Read by header name if your integration previously used fixed column positions. Parsed JSON adds line numbers and includes `failure_count` on PAM summaries.

See the [examples](docs/examples.md) and [parser coverage](docs/parser-coverage.md) for supported formats, counting rules, and output details.

## v1.1.0

Added rule-based SSH brute-force detection and optional JSON summary export after the production-readiness refactor.
