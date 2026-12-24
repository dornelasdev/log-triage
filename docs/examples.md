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

## Case Manifest Coverage

Create a UTF-8 JSON manifest next to the saved logs or in a directory above them.

```json
{
  "sources": [
    {"id": "tokyo", "path": "legacy.log", "year": 2024, "timezone": "Asia/Tokyo"},
    {"id": "utc", "path": "iso.log", "year": 2023, "timezone": "UTC"}
  ]
}
```

Source IDs are unique and case-sensitive. Use 1 to 64 ASCII letters, digits,
hyphens, or underscores, starting with a letter or digit. Paths use forward
slashes and must name existing regular files inside the manifest directory.
Absolute paths, parent traversal, and symlinks resolving outside that directory
are rejected.

The optional `year` is an integer from 1 to 9999, and `timezone` is an IANA
name. Defaults are the current local year and `Europe/Lisbon`. ISO timestamps
retain their explicit offsets.

```bash
uv run --locked --offline python triage.py --case-manifest tests/fixtures/case_coverage/manifest.json
```

```text
Case parse coverage (all):
- tokyo: 1 parsed, 1 skipped
- utc: 1 parsed, 0 skipped
```

The two records describe the same instant. Totals follow manifest order.
Blank lines are ignored, and lines excluded by an optional `-t` filter count
as skipped.

Add `--case-evidence` to print source identities and evidence as JSON:

```bash
uv run --locked --offline python triage.py \
  --case-manifest tests/fixtures/case_coverage/manifest.json --case-evidence
```

Each source entry includes its SHA-256 digest, parsed and skipped totals,
and references identified by `source_id` and one-based `line_number`.
Blank lines leave gaps in the references. The digest covers the exact bytes
parsed, including blank lines, skipped lines, and original line endings.
Compare it with `shasum -a 256 path/to/source.log` to verify a saved file.

Findings use the existing SSH rules and default threshold and window within
each source. The JSON omits raw log lines and does not create output files.
Evidence mode reads UTF-8 logs up to 8 MiB per source and 32 MiB per case.
Use `-i` for the existing single-file JSON and CSV exports.

### Correlate Saved Case Sources

```bash
uv run --locked --offline python triage.py \
  --case-manifest tests/fixtures/case_correlation/manifest.json \
  --case-correlate --ssh-threshold 2
```

The `correlation` section contains one success-after-failures finding in this
fixture. The legacy Tokyo-time failures and ISO login match by hostname, account,
normalized IP, and timestamp. The two failure lines under `mirror` cite their
`duplicate_of` references and contribute zero attempts.

Case correlation uses `--ssh-threshold` and `--ssh-window` for failure bursts
within the same host, account, and source IP. A follow-up login must occur
strictly after its qualifying burst and within five minutes. Each case finding
must use contributing failures from different sources or a login from a
different source than at least one counted failure. The original per-source
findings remain in `sources` with their existing defaults.

Copies are confirmed by matching full-file SHA-256 and line number. The first
copy in manifest order supplies the counted record. Copies normalized to
conflicting timestamps are listed under `conflicting_timestamps` and excluded
from case correlation. Similar password records or nearby PAM failure evidence
across different snapshots are listed under `possible_overlap`. Their counts
remain separate, and affected alerts set `overlap_uncertain`. Review those
findings because partially overlapping exports can inflate their counts.

### Review a Case Timeline

```bash
uv run --locked --offline python triage.py \
  --case-manifest tests/fixtures/case_correlation/timeline.json \
  --case-timeline --ssh-threshold 2
```

`--case-timeline` includes the correlation report and adds a `timeline`
section. Each `finding_index` is the one-based position in
`correlation.detections`. Entries are sorted by UTC instant, then by source
ID and physical line number. They contain references and event types with
no raw log text or command contents.

The timeline labels counted failures, the accepted login, corroborating
records, duplicates, and possible overlaps. Attempt counts come from the
finding. Duplicates retain their original reference and receive zero credit.
Possible overlaps retain their uncertainty label even when the correlation
rule counted them.

Nearby sudo and cron activity is labeled `context`. It must match the
finding's host and account and fall from 60 seconds before the first counted
failure through 60 seconds after the last counted failure or observed login,
inclusive. Repeated copies of the same context line use the first source in
manifest order. Copies with conflicting timestamps are omitted. Use the
default `-t all` for context across services.

In the fixture, `activity:1` is a same-account sudo event and `activity:4`
is a cron event at the time boundary. Both are context. The finding still
counts two failures.

### Export an Analyst Handoff

```bash
uv run --locked --offline python triage.py \
  --case-manifest tests/fixtures/case_correlation/timeline.json \
  --case-handoff case-review --ssh-threshold 2
```

The destination must be a new directory under an existing parent. The command
writes `case.json` and `handoff.md` there and reports the destination.

- `case.json` uses `schema_version: 1` and includes the case timeline report, source
  SHA-256 digests, original line references, effective timestamp and rule
  settings, skipped-line reasons, and limitations.
- `handoff.md` summarizes coverage and findings for another analyst. It lists
  evidence separately from nearby activity and identifies duplicates and
  uncertain overlaps. Longer reference lists are available in the JSON.

Both files omit raw log lines and command contents. Share the manifest and
matching source snapshots separately through your approved evidence workflow.
Use the source ID to locate the file and verify its digest before opening a
referenced line. The same snapshots, source order, and effective settings
produce byte-identical exports. Specify `year` for legacy sources to keep
replay stable across calendar years.

### Guided Review Case

From the project root, run the exercise with a new destination directory:

```bash
uv run --locked --offline python triage.py \
  --case-manifest tests/fixtures/case_review/manifest.json \
  --case-handoff guided-review --ssh-threshold 2
```

In `guided-review/handoff.md` and `case.json`, expect:

- Two cross-source findings, a brute-force alert and a successful login after failures. Each counts two failures. The follow-up cites the accepted login at `journal:2`.
- `auth:1` and `journal:1` are possible copies in different snapshots. Both are counted and both findings are marked uncertain. Review the original sources before treating the count as independent attempts.
- `legacy_utc:1` and `legacy_tokyo:1` refer to the same snapshot with different timezone settings. They are excluded from cross-source correlation. Verify which timezone was used when the log was written.
- `journal:3` is skipped with `unknown_service`. The report lists the reference and reason so you can review that line separately.

### Inspect Case Parsing Gaps

```bash
uv run --locked --offline python triage.py \
  --case-manifest tests/fixtures/case_gaps/manifest.json --case-evidence -t sshd
```

Expect one parsed event at `auth:2` and six skipped records. The
`skipped_by_category` counts are one filtered record (cron at `auth:3`),
two invalid timestamps (`auth:1` and `auth:6`), and three unsupported
formats (`auth:4`, `auth:5`, and `auth:7`). The skipped references
retain their exact reason and omit the original log text. The same
categories appear in the Markdown handoff.

### Explain Case Correlation

```bash
uv run --locked --offline python triage.py \
  --case-manifest tests/fixtures/case_review/manifest.json --case-explain --ssh-threshold 2
```

`--case-explain` enables correlation and adds `correlation.explanations` to
the case JSON, including when writing a handoff. Finding indexes are
one-based. Per-finding evidence lists the credited attempts and why a record
was counted or retained with zero credit, such as a confirmed snapshot copy
or an observed login. The overlap section cites example neighbors and gives
the reason (matching password event or nearby PAM failure). Exclusions cite
the copies of a snapshot line whose normalized timestamps disagree.

The guided fixture shows `auth:1` and `journal:1` as possible copies that
still contribute one attempt each. `legacy_utc:1` and `legacy_tokyo:1` are
excluded from cross-source correlation. Overlap examples are representative.
They neither prove duplication nor change the counts. The JSON omits raw
log lines.

### Verify a Received Handoff

After generating the guided handoff, compare the SHA-256 digests in its
`case.json` against the local files resolved by the manifest:

```bash
uv run --locked --offline python triage.py \
  --case-manifest tests/fixtures/case_review/manifest.json \
  --case-verify guided-review/case.json
```

The JSON lists each source by ID. `match` means the bytes have the recorded
digest. `altered` means the digests differ. `missing` means the source ID or
file is absent. `unexpected` identifies an extra manifest source. Exit
status is 0 for a complete match, 1 for any discrepancy, and 2 for invalid
input or a read error. The unchanged guided fixture reports four matches.

Verification hashes local files without parsing their log lines and does
not modify the manifest or handoff. It compares bytes against the recorded
digests. It does not authenticate the handoff or verify the analysis,
timestamps, manifest settings, or Markdown content.

### Compare Two Saved Handoffs

Run from the project root using two new destination directories:

```bash
uv run --locked --offline python triage.py \
  --case-manifest tests/fixtures/case_correlation/manifest.json \
  --case-handoff compare-before --ssh-threshold 2
uv run --locked --offline python triage.py \
  --case-manifest tests/fixtures/case_correlation/manifest_utc.json \
  --case-handoff compare-after --ssh-threshold 2
uv run --locked --offline python triage.py \
  --case-compare compare-before/case.json compare-after/case.json
```

The two manifests point to the same logs. The second interprets the legacy
failure timestamps in UTC instead of Tokyo time. Expect no source, digest, or
coverage changes. The configuration diff lists the timezone change for
`auth` and `mirror`, and the one follow-up finding appears only under `before`.

The JSON separates added or removed source IDs, changed digests for retained
IDs, applied settings, coverage totals and line-level gap changes, findings,
and uncertain references. A `null` before or after value indicates an addition
or removal. Exit status is **0** for no differences in those sections, **1**
for differences, and **2** for invalid input or a read error.

Comparison reads schema-version-1 handoffs directly. It does not open or
verify source logs, rerun rules, or include raw log text. Follow-up findings
match by the accepted login's source and line within the same scope.
Brute-force findings match by scope and source IP, plus host and account
for cross-source findings. Renamed sources or shifted login lines can appear
as removals and additions. Timeline context, optional explanation details,
and Markdown prose are outside the comparison.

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
