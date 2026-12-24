# Changelog

## Unreleased

- Group CLI help by workflow and add a guided synthetic case for reviewing possible overlap, conflicting timestamps, and skipped lines.
- Distinguish filtered records, unsupported formats, and invalid timestamps in case coverage. Impossible dates are reported by source and line without aborting the case.
- Add opt-in correlation explanations with evidence contributions, overlap examples, and conflicting timestamp exclusions.
- Verify saved handoff source digests offline against a local manifest, with per-source results and exit status.
- Compare two saved case handoffs offline with separate differences for source membership, digests, configuration, coverage, findings, and uncertainty.

## v1.3.0

Log Triage adds an opt-in workflow for reviewing several saved logs and handing off an investigation to another analyst.

### Offline Case Triage

- Use `--case-manifest` to validate local sources, apply per-source timestamp settings, and review parse coverage.
- Use `--case-evidence` to trace records and findings to a source ID and original line number. Each source includes the SHA-256 digest of the bytes analyzed.
- Use `--case-correlate` to match SSH activity across saved sources. Confirmed copies receive zero credit. Possible overlap is flagged, and copies with conflicting timestamps are excluded from cross-source correlation.
- Use `--case-timeline` to show findings in UTC order and label nearby same-host, same-account sudo and cron activity as context.
- Use `--case-handoff DIRECTORY` to write deterministic `case.json` (schema version 1) and `handoff.md` with findings, coverage gaps, evidence references, and limitations. The export omits raw log lines and command contents.

### Upgrade Notes

- The single-file CLI and its export formats remain available. Case analysis is opt-in and uses saved local files.
- The dependency lock retains the same dependency versions.

See the [case quickstart](README.md#case-handoff-quickstart) for an example with synthetic logs.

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
