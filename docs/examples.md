# Examples

This page shows common ways to run the tool against the included sample logs.

## Baseline Sample

File:

`sample-logs/auth.log`

Purpose:

Clean mixed auth log used as the default input sample.

Command:

```bash
uv run python triage.py -i sample-logs/auth.log -t all -o both
```

Expected behavior:
- Parses supported `sshd`, `sudo`, and `cron` events.
- Generates parsed JSON/CSV outputs.
- Generates unparsed outputs only if unsupported lines are present.

## Ubuntu PoC Sample

File:

`sample-logs/ubuntu_poc.log`

Purpose:

Sanitized logs generated from an Ubuntu VM. This sample contains password login attempts, session context, PAM summaries, and sudo and cron activity.

Command:

```bash
uv run python triage.py -i sample-logs/ubuntu_poc.log -t all -o both
```

Expected behavior:
- Parses SSH accepted/failed password events.
- Parses sudo command execution.
- Parses cron command events.
- Includes the SSH pre-auth disconnect as a parsed context event.

Expected summary:
```text
Total events parsed: 9
Lines skipped: 0
```

## Legacy Source Year and Timezone

Supply the year and IANA timezone of the machine that wrote the legacy timestamps.

```bash
uv run python triage.py -i tests/fixtures/ssh_source_timestamps.log -o json \
  --source-year 2024 --source-timezone Asia/Tokyo
```

In the fixture, the tool interprets `Jan  1 01:00:00` as
`2024-01-01T01:00:00+09:00`. The ISO entry keeps
`2023-12-31T16:00:00+00:00`, which is the same instant.

## Service Filtering

Parse only SSH events:

```bash
uv run python triage.py -i sample-logs/ubuntu_poc.log -t sshd -o json
```

Expected behavior:
- SSH password events are parsed.
- SSH PAM aggregate failure evidence is parsed and reconciled with explicit failures.
- Sudo and cron lines are reported as `service_filtered_by_type`.
- SSH pre-auth disconnects are exported with their input line numbers and contribute zero failed attempts.

## Output Selection

Generate only CSV:

```bash
uv run python triage.py -i sample-logs/auth.log -t all -o csv
```

Generate only JSON:

```bash
uv run python triage.py -i sample-logs/auth.log -t all -o json
```

Generate both:

```bash
uv run python triage.py -i sample-logs/auth.log -t all -o both
```

## SSH Brute-Force Detection

The default rule detects 5 failed SSH authentications from one source IP within 60 seconds:

```bash
uv run python triage.py -i sample-logs/auth.log -o json --export-summary
```

Threshold and window values can be adjusted. This command detects the two close SSH failures in the Ubuntu PoC sample:

```bash
uv run python triage.py -i sample-logs/ubuntu_poc.log -o json --source-year 2026 --ssh-threshold 2 --ssh-window 30 --export-summary
```

Detection results always appear in the terminal summary. With `--export-summary`, the full report is also written to `outputs/summary.json`.

The Ubuntu example also prints one success-after-failures alert for the
accepted login on line 5, following the two counted failures on lines 1 and 2.

## Unparsed Events

When one or more lines cannot be parsed, the tool writes them to `outputs/unparsed_events.json` and `outputs/unparsed_events.csv`.
Reason labels include:
- `invalid_timestamp`
- `header_no_match`
- `service_filtered_by_type`
- `unknown_service`
- `message_no_match`
