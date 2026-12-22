# Parser Coverage

This document describes what the parser currently supports, what it intentionally skips, and which log formats are good candidates for future expansion.

## Timestamp Formats

Supported timestamp formats:

```text
Jun 27 13:51:07
2026-06-27T13:55:01.394782+01:00
2026-06-27T13:55:01+01:00
```

Notes:
- Legacy syslog timestamps lack a year and timezone. The defaults are the current local year and `Europe/Lisbon`. Use `--source-year YEAR` and `--source-timezone IANA_ZONE` to override them.
- The selected year applies to all legacy lines in the input. Split legacy logs by year when they cross a year boundary.
- A repeated local time during a daylight-saving transition uses its first occurrence. Use logs with explicit offsets when that distinction matters.
- ISO timestamps retain their own year and offset in `iso_timestamp`, including when source options are supplied.

## Supported Services

Currently supported service routing:

| Service value | Parser |
| --- | --- |
| `sshd` | SSH parser |
| `sudo` | Sudo parser |
| `CRON` | Cron parser |
| `cron` | Cron parser |
| `crond` | Cron parser |

Unsupported services are written to unparsed outputs with `unknown_service`.

## SSH Coverage

Supported SSH message patterns:

```text
Accepted password for <username> from <source_ip> port <source_port> <protocol>
Failed password for <username> from <source_ip> port <source_port> <protocol>
Failed password for invalid user <username> from <source_ip> port <source_port> <protocol>
pam_unix(sshd:session): session opened for user <username>(uid=<uid>) by <target_user>(uid=<target_uid>)
Connection closed by authenticating user <username> <source_ip> port <source_port> [preauth]
Disconnected from invalid user <username> <source_ip> port <source_port> [preauth]
Connection closed by <source_ip> port <source_port> [preauth]
PAM <count> more authentication failures; logname=<logname> uid=<uid> euid=<euid> tty=<tty> ruser=<ruser> rhost=<source_ip> user=<username>
```

Extracted fields:

- `event_type`
- `user_validity`
- `username`
- `source_ip`
- `source_port`
- `protocol`
- `uid`
- `target_user`
- `failure_count`

Notes:
- `source_ip` is validated with Python's `ipaddress` module.
- IPv4 and IPv6 addresses are both supported.
- PAM aggregate lines are parsed as `pam_authentication_failure_aggregate` events.
- Supported `Connection closed by` and `Disconnected from` records with the `[preauth]` marker are exported as `ssh_preauth_disconnect`. The account is included when present. These records appear in the parsed events and summary counts and contribute zero attempts to brute-force detection.

### PAM Aggregate Counting

OpenSSH can emit a PAM aggregate line alongside explicit `Failed password` lines for the same authentication session. The detector uses a conservative reconciliation rule:

- Explicit failure events are always retained as individual attempts.
- When hostname, username, PID, source IP, and time window match, the aggregate contributes only the portion not already represented by explicit failures.
- Repeated aggregate lines for the same PID-backed session use the strongest observed count rather than being summed.
- For PID-less summaries from the same host, user, and source IP, a gap at or below the configured detection window keeps successive summaries in one group. Only the largest reported count contributes, so nearby summaries reporting 2 and 3 failures contribute at most 3 inferred attempts. This can undercount separate sessions when the log omits their PIDs.
- Aggregate evidence from distinct PID contexts or separate time windows remains distinct.
- If PID context is missing and an explicit failure may overlap, the aggregate is treated as corroboration and adds no attempts. This can undercount ambiguous logs, but avoids producing inflated alerts.
- Aggregate-only attempts inherit the aggregate line's timestamp because the individual failure times are not present in that message.

### Alert Evidence

Each detection in `summary.json` includes an `evidence` list sorted by
`line_number`. These are one-based physical line numbers in the report's
`input_file`, including gaps for blank or skipped lines. Parsed JSON and CSV
use the same line numbers.

Each reference includes the parsed `event_type` and `contributed_attempts`.
Explicit failures contribute one attempt. A PAM summary may contribute
inferred attempts or zero if it was suppressed. Zero-count references
are included when linked to counted evidence in the selected alert window,
even if the referenced line falls outside the window. The references contain
no raw log text. Use the original, unmodified input file to resolve them.

### Successful Login After Failures

The `ssh_success_after_failures` rule uses `--ssh-threshold` and
`--ssh-window` for the preceding burst. The last counted failure must be
strictly earlier than the accepted password login and at most 300 seconds
before it. The source IP, hostname, and account must all match. Timestamp
ordering takes precedence over file order. Records with equal timestamps
cannot establish which came first.

Duplicate accepted records with the same timestamp, source IP, host, user,
PID, and source port yield one alert. The JSON alert contains
`success_timestamp`, `followup_window_seconds`, and the accepted line in
`evidence` with zero contributed attempts. The failure count uses the
same PAM deduplication rules on records timestamped before the login.
The rule reports the observed sequence for review.

Currently unsupported SSH examples:

```text
Connection closed by 203.0.113.10 port 61827
```

These lines pass timestamp/header parsing, but are reported as `message_no_match`.

## Sudo Coverage

Supported sudo message patterns:

```text
pam_unix(sudo:auth): authentication failure; logname=<logname> uid=<uid> euid=<euid> tty=<tty> ruser=<ruser> rhost=<rhost> user=<user>
<username> : TTY=<tty> ; PWD=<pwd> ; USER=<target_user> ; COMMAND=<command>
```

Extracted fields:

- `event_type`
- `username`
- `logname`
- `uid`
- `euid`
- `tty`
- `ruser`
- `rhost`
- `target_user`
- `command`
- `pwd`

Currently unsupported sudo examples:

```text
pam_unix(sudo:session): session opened for user root(uid=0) by analyst(uid=1000)
pam_unix(sudo:session): session closed for user root
```

## Cron Coverage

Supported cron message patterns:

```text
(<username>) CMD (<command>)
(<username>) START (<command>)
```

Extracted fields:

- `event_type`
- `username`
- `command`

Currently unsupported cron examples:

```text
(CRON) info (No MTA installed, discarding output)
(CRON) INFO (pidfile fd = 3)
(CRON) INFO (Running @reboot jobs)
pam_unix(cron:session): session opened for user analyst(uid=1000) by analyst(uid=0)
pam_unix(cron:session): session closed for user analyst
```

## Unparsed Reason Labels

The tool currently reports these reason labels:

| Reason | Meaning |
| --- | --- |
| `invalid_timestamp` | The line does not start with a supported timestamp format, or in case mode the matched timestamp cannot be normalized (for example, February 30). |
| `header_no_match` | The timestamp looks valid, but the full log header could not be parsed. |
| `service_filtered_by_type` | The selected `-t/--type` filter excluded the service. In case mode this reason applies only to supported services. |
| `unknown_service` | The service does not have a parser. |
| `message_no_match` | The service is supported, but the message does not match a supported pattern. |

Case evidence and handoff JSON keep each skipped line's source ID, physical
line number, and reason. The additive `skipped_by_category` object groups
nonzero counts per source as `filtered`, `unsupported_format` (header, service,
or message), or `invalid_timestamp`. Case parsing continues after an invalid
date. Case reports omit the skipped text. Single-file skip behavior and
exports retain their existing format.

## Expansion Candidates

Good next parser additions:

- SSH session closed events
- Sudo session opened/closed events
- Cron info/session events
- `pkexec` / `polkit` events
