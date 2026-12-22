import json
from collections import Counter
from contextlib import suppress

from logtriage.case_timeline import CONTEXT_WINDOW_SECONDS
from logtriage.config import DEFAULT_SSH_THRESHOLD, DEFAULT_SSH_WINDOW_SECONDS
from logtriage.detection import SSH_SUCCESS_FOLLOWUP_SECONDS


SCHEMA_VERSION = 1
BRIEF_REFERENCE_LIMIT = 6
LIMITATIONS = (
    "Findings describe the supplied snapshots and do not establish compromise or completeness.",
    "Skipped and filtered lines were not evaluated. Blank lines leave gaps in line numbering.",
    "PAM counts may be inferred at the summary timestamp. Missing PIDs can cause undercounts.",
    "Confirmed copies contribute zero attempts. Possible overlaps can inflate counts.",
    "Conflicting SSH timestamps are excluded from cross-source correlation.",
    "Sudo and cron context does not contribute to SSH findings or establish causality.",
)


def build_handoff(report, sources):
    source_settings = {
        source.source_id: {"year": source.year, "timezone": source.timezone}
        for source in sources
    }
    return {
        "schema_version": SCHEMA_VERSION,
        **report,
        "settings": {
            "per_source_ssh_threshold": DEFAULT_SSH_THRESHOLD,
            "per_source_ssh_window_seconds": DEFAULT_SSH_WINDOW_SECONDS,
            "ssh_followup_seconds": SSH_SUCCESS_FOLLOWUP_SECONDS,
            "timeline_context_seconds": CONTEXT_WINDOW_SECONDS,
            "source_timestamps": source_settings,
        },
        "coverage": [
            {
                "source_id": source["source_id"],
                "skipped_by_reason": dict(sorted(Counter(
                    record["reason"] for record in source["skipped"]
                ).items())),
            }
            for source in report["sources"]
        ],
        "limitations": list(LIMITATIONS),
    }


def _references(entries):
    visible = ", ".join(
        f"`{entry['source_id']}:{entry['line_number']}`"
        for entry in entries[:BRIEF_REFERENCE_LIMIT]
    )
    remaining = len(entries) - BRIEF_REFERENCE_LIMIT
    return f"{visible} (+{remaining} in case.json)" if remaining > 0 else visible or "None"


def render_handoff(case):
    correlation = case["correlation"]
    lines = [
        "# Log Triage Case Handoff",
        "",
        f"Schema version `{case['schema_version']}`. Service filter `{case['service_filter']}`.",
        f"Case correlation uses {correlation['ssh_threshold']} failures in "
        f"{correlation['ssh_window_seconds']} seconds.",
        "",
        "## Sources and Coverage",
        "",
    ]
    for source, coverage in zip(case["sources"], case["coverage"], strict=True):
        source_id = source["source_id"]
        totals = source["totals"]
        gaps = ", ".join(
            f"`{reason}` ({count})" for reason, count in coverage["skipped_by_reason"].items()
        ) or "none"
        categories = ", ".join(
            f"`{category}` ({count})" for category, count in source["skipped_by_category"].items()
        ) or "none"
        lines.append(
            f"- `{source_id}` — {totals['events_parsed']} parsed, {totals['lines_skipped']} "
            f"skipped, {len(source['detections'])} per-source finding(s). "
            f"Gap categories: {categories}. Skipped reasons: {gaps}. SHA-256 `{source['sha256']}`."
        )

    lines.extend(["", "## Per-Source Findings", ""])
    if not any(source["detections"] for source in case["sources"]):
        lines.append("No per-source findings with the default rule settings.")
    for source in case["sources"]:
        for finding in source["detections"]:
            lines.append(
                f"- `{source['source_id']}` / `{finding['rule']}` — "
                f"{finding['failed_attempts']} failed attempts. "
                f"Evidence: {_references(finding['evidence'])}."
            )

    lines.extend(["", "## Cross-Source Findings", ""])
    if not correlation["detections"]:
        lines.append("No cross-source findings with the selected settings.")
    for finding, timeline in zip(correlation["detections"], case["timeline"], strict=True):
        entries = timeline["entries"]
        context = [entry for entry in entries if entry["role"] == "context"]
        evidence = [
            entry for entry in entries
            if entry["role"] in {"counted_failure", "accepted_login", "corroborating"}
        ]
        overlaps = [entry for entry in entries if entry["role"] == "possible_overlap"]
        duplicates = [entry for entry in entries if entry["role"] == "duplicate"]
        lines.extend([
            f"### Finding {timeline['finding_index']} — `{finding['rule']}`",
            "",
            f"- Failed attempts counted by the rule: {finding['failed_attempts']}.",
            f"- Failure interval: `{finding['first_seen']}` to `{finding['last_seen']}`.",
        ])
        if "success_timestamp" in finding:
            lines.append(f"- Observed login at `{finding['success_timestamp']}`.")
        lines.extend([
            f"- Evidence references: {_references(evidence)}.",
            f"- Nearby context: {_references(context)}.",
            f"- Confirmed copies with zero credit: {_references(duplicates)}.",
            f"- Evidence with possible overlap: {_references(overlaps)}.",
        ])

    lines.extend([
        "",
        "## Review Notes",
        "",
        f"- Possible overlap across the case: {_references(correlation['possible_overlap'])}.",
        f"- Conflicting SSH timestamps: {_references(correlation['conflicting_timestamps'])}.",
        *(f"- {note}" for note in case["limitations"]),
        "- Use the original manifest and matching source snapshots to resolve the one-based line "
        "references. See `case.json` for full timelines, per-source findings, and applied settings.",
    ])
    return "\n".join(lines) + "\n"


def write_case_handoff(directory, report, sources):
    case = build_handoff(report, sources)
    files = {
        "case.json": json.dumps(case, indent=2, sort_keys=True) + "\n",
        "handoff.md": render_handoff(case),
    }
    directory.mkdir()
    created = []
    try:
        for name, content in files.items():
            path = directory / name
            with path.open("x", encoding="utf-8", newline="\n") as file:
                created.append(path)
                file.write(content)
    except OSError:
        for path in created:
            with suppress(OSError):
                path.unlink()
        with suppress(OSError):
            directory.rmdir()
        raise
