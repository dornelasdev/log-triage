# Log Triage Tool

A Python-based log parser focused on SOC L1 workflows.
It reads Linux-style auth logs, parses supported services, and exports normalized events to JSON and/or CSV.
*This project is primarily a learning-focused SOC log parsing exercise.*


## Features
- Parses syslog-style headers with optional PID:
  - `service[pid]: message`
  - `service: message`
- Supports multiple log sources:
  - `sshd`
  - `sudo`
  - `cron` / `crond` / `CRON`
- SSH parsing:
  - `Accepted` and `Failed` events.
  - `ssh_session_opened` events.
  - `ssh_preauth_disconnect` events for connection context.
  - PAM aggregate authentication-failure evidence.
  - user validity (`valid` / `invalid`)
  - IP extraction and validation with `ipaddress` (IPv4 + IPv6)
- Sudo parsing:
  - `authentication_failure` (PAM auth failures)
  - `command_executed` (command execution format)
- Cron parsing:
  - `CMD` and `START`
- Timestamp normalization:
  - supports legacy syslog timestamps and ISO timestamps with timezone offsets.
  - keeps original `timestamp` and adds `iso_timestamp`.
  - accepts `--source-year` and `--source-timezone` for legacy syslog imports.
- Output formats:
  - `-o csv`
  - `-o json`
  - `-o both`
  - `-i/--input` for selecting a log file
  - If no flag is provided, prompts in terminal: `json/csv/both`.
- Unparsed event reporting:
  - `invalid_timestamp`
  - `header_no_match`
  - `service_filtered_by_type`
  - `unknown_service`
  - `message_no_match`
- Rule-based SSH brute-force detection:
  - groups failed authentications by source IP.
  - detects the strongest time window for each IPv4 or IPv6 source.
  - reconciles PAM aggregates with explicit failures and deduplicates nearby PID-less summaries.
  - defaults to 5 failures within 60 seconds.
  - supports configurable thresholds and time windows.
- Flags an observed SSH password login within five minutes of a qualifying failure burst for the same host, account, and source IP.
- Optional `summary.json` export with parsing totals, event breakdowns, detection settings, and source-line references for alerts.
- Opt-in case manifest for checking parse coverage across multiple saved logs with per-source timestamp settings.


## Project Structure

- `triage.py`
  Command-line entry point.
- `pyproject.toml`
  Project metadata and dependency declarations managed with `uv`.
- `uv.lock`
  Exact, reproducible development dependency versions.
- `logtriage/cli.py`
  CLI argument parsing and output selection.
- `logtriage/pipeline.py`
  Main parsing workflow.
- `logtriage/router.py`
  Service-based message routing.
- `logtriage/schema.py`
  Output field definitions.
- `logtriage/writers.py`
  JSON/CSV output generation.
- `logtriage/summary.py`
  Summary report construction and terminal output.
- `logtriage/detection.py`
  SSH brute-force detection and successful-login correlation.
- `logtriage/parsers/header.py`
  Header parsing + timestamp normalization.
- `logtriage/parsers/ssh.py`
  SSH message parser and regex.
- `logtriage/parsers/sudo.py`
  Sudo auth-failure and command parser.
- `logtriage/parsers/cron.py`
  Cron message parser.
- `sample-logs/`
  Input samples, including a sanitized Ubuntu PoC log.
- `outputs/`
  Generated files created at runtime.
- `docs/`
  Examples, parser coverage, and manual validation notes.


## How It Works

1. Read each line from the selected input file.
2. Validate basic timestamp format.
3. Parse header.
4. Route message parsing by `service`.
5. Merge header + parsed message into a unified event object.
6. Evaluate SSH failure bursts and correlate qualifying bursts with subsequent password logins.
7. Export events as CSV, JSON, or both.
8. Optionally export the summary and detections to `outputs/summary.json`.


## Setup

Install `uv`, then create the project environment and install its locked dependencies:

```bash
uv sync --locked
```

### Case Handoff Quickstart

From the project root, run the included synthetic case:

```bash
uv run --locked --offline python triage.py \
  --case-manifest tests/fixtures/case_correlation/timeline.json \
  --case-handoff case-review --ssh-threshold 2
```

Use a new destination directory. The command writes `case-review/case.json`
and `case-review/handoff.md`. Expect one cross-source finding with two counted
failures (`auth:1`, `auth:2`) and an accepted login (`journal:1`).
The confirmed copies (`mirror:1`, `mirror:2`) add zero attempts. The report
shows no possible overlap and lists `activity:1` and `activity:4` as context.

Run `uv run --locked --offline python triage.py --help` to see options grouped
by workflow. Then try the [guided review case](docs/examples.md#guided-review-case)
to practice reviewing possible overlap, conflicting timestamps, and skipped lines.

## Usage

From project root:

```bash
uv run python triage.py -o json
uv run python triage.py -o csv
uv run python triage.py -o both
uv run python triage.py -t sshd -o json
uv run python triage.py -i sample-logs/auth.log -t all -o both
uv run python triage.py -i sample-logs/ubuntu_poc.log -t all -o both
uv run python triage.py -i sample-logs/auth.log -o json --export-summary
uv run python triage.py -i sample-logs/ubuntu_poc.log -o json --ssh-threshold 2 --ssh-window 30 --export-summary
```

Without flags:

```bash
uv run python triage.py
```

The program will prompt:

```text
Output format? [json/csv/both]:
```

For runnable examples, see [docs/examples.md](docs/examples.md).
For supported and unsupported parser patterns, see [docs/parser-coverage.md](docs/parser-coverage.md).
For manual validation notes, see [docs/test-runs.md](docs/test-runs.md).
For release highlights and output compatibility notes, see [CHANGELOG.md](CHANGELOG.md).

### Case Coverage

Use a case manifest to print separate parsed and skipped totals for saved logs:

```bash
uv run --locked --offline python triage.py --case-manifest tests/fixtures/case_coverage/manifest.json
```

Add `--case-evidence` for JSON with source digests, line references, and per-source findings. Use `--case-correlate` for cross-source SSH findings and overlap warnings, or `--case-timeline` to also see nearby sudo and cron activity in UTC order. Use `--case-handoff DIRECTORY` to save a versioned case JSON and an analyst Markdown brief. [Case examples](docs/examples.md#case-manifest-coverage)

Case evidence separates filtered records, unsupported formats, and invalid
timestamps. An invalid date is reported at its original source line and
analysis continues. [Parsing gap example](docs/examples.md#inspect-case-parsing-gaps)

Use `--case-explain` to see why correlation counted, flagged, or excluded
evidence. [Explanation example](docs/examples.md#explain-case-correlation)

Use `--case-verify CASE_JSON` to check a received handoff against the source
files named in your local manifest. [Verification example](docs/examples.md#verify-a-received-handoff)

Use `--case-compare BEFORE AFTER` to compare two saved `case.json` reports.
[Comparison example](docs/examples.md#compare-two-saved-handoffs)

## Testing

Run the automated test suite:

```bash
uv run --locked pytest
```

## Output Schema

Core fields:
- timestamp
- iso_timestamp
- hostname
- service
- pid
- event_type
- username
- message
- line_number

Additional fields are filled when available (for example, SSH network fields or sudo-specific fields):
- user_validity, source_ip, source_port, protocol
- failure_count
- logname, uid, euid, tty, ruser, rhost, target_user, command, pwd

Non-applicable fields remain empty in CSV / `null` in JSON.

The optional `outputs/summary.json` report contains:
- parsed and skipped totals
- counts by service and event type
- SSH detection configuration
- rule-based detection results with per-line attempt contributions

### Roadmap (Short-Term)

The offline case workflow now covers manifest validation, evidence traceability, cross-source correlation, a timeline, and analyst handoff.

- Expand detection rules beyond SSH brute-force activity.
- Add configurable output paths and detection profiles.

## Known Limitations
- Parsing currently focuses on specific message formats per service.
- Unsupported formats are skipped and counted in `lines_skipped`.
- SSH brute-force detection reports one strongest qualifying window per source IP and parser run.
- PAM aggregate counts are treated as corroborating evidence when overlap cannot be resolved safely because PID context is missing.

#### Disclaimer

- Sample logs are sanitized and used for educational purposes.
- This project does not replace SIEM tooling.
