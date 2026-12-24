import json
import sys
from collections import Counter
from dataclasses import replace
from datetime import datetime
from hashlib import sha256
from io import StringIO

from logtriage.case_compare import compare_handoffs
from logtriage.case_correlation import correlate_case_sources
from logtriage.case_handoff import write_case_handoff
from logtriage.case_manifest import load_case_manifest
from logtriage.case_timeline import build_case_timeline
from logtriage.case_verify import verify_case_handoff
from logtriage.cli import get_output
from logtriage.config import (
    DEFAULT_SOURCE_TIMEZONE,
    DEFAULT_SSH_THRESHOLD,
    DEFAULT_SSH_WINDOW_SECONDS,
)
from logtriage.detection import detect_ssh_brute_force, detect_ssh_success_after_failures
from logtriage.parsers.header import parse_log_line, regex_timestamp
from logtriage.router import route_message
from logtriage.schema import GAP_CATEGORIES
from logtriage.summary import build_summary, print_summary
from logtriage.writers import write_outputs, write_summary


MAX_EVIDENCE_SOURCE_BYTES = 8 * 1024 * 1024
MAX_EVIDENCE_CASE_BYTES = 32 * 1024 * 1024


def _parse_lines(lines, selected_type, *, year, timezone, case_mode=False):
    unparsed_events = []
    events = []

    for line_number, line in enumerate(lines, start=1):
        line = line.strip()
        if not line:
            continue

        service_guess = None
        if not regex_timestamp.match(line):
            skip_reason = "invalid_timestamp"
        else:
            try:
                parsed_header = parse_log_line(line, year=year, tz_name=timezone)
            except ValueError:
                if not case_mode:
                    raise
                skip_reason = "invalid_timestamp"
            else:
                if parsed_header is None:
                    skip_reason = "header_no_match"
                else:
                    service_guess = parsed_header["service"]
                    parsed_message, skip_reason = route_message(
                        service_guess, parsed_header["message"], selected_type,
                        classify_unknown_first=case_mode,
                    )
                    if parsed_message is not None:
                        events.append({**parsed_header, **parsed_message, "line_number": line_number})
                        continue

        if case_mode:
            record = {"reason": skip_reason, "line_number": line_number}
        else:
            record = {"line": line, "reason": skip_reason, "service_guess": service_guess}
        unparsed_events.append(record)
    return events, unparsed_events


def parse_input(input_path, selected_type, *, year=None, timezone=DEFAULT_SOURCE_TIMEZONE):
    with open(input_path, "r") as file:
        return _parse_lines(file, selected_type, year=year, timezone=timezone)


def _detect_input(events, threshold, window_seconds):
    detections = detect_ssh_brute_force(events, threshold, window_seconds)
    detections.extend(detect_ssh_success_after_failures(events, threshold, window_seconds))
    return detections


def _source_evidence(source, data, selected_type):
    with StringIO(data.decode("utf-8"), newline=None) as lines:
        events, unparsed = _parse_lines(
            lines, selected_type, year=source.year, timezone=source.timezone, case_mode=True,
        )
    detections = _detect_input(events, DEFAULT_SSH_THRESHOLD, DEFAULT_SSH_WINDOW_SECONDS)
    for detection in detections:
        for reference in detection["evidence"]:
            reference["source_id"] = source.source_id

    report = {
        "source_id": source.source_id,
        "sha256": sha256(data).hexdigest(),
        "totals": {"events_parsed": len(events), "lines_skipped": len(unparsed)},
        "skipped_by_category": dict(sorted(Counter(
            GAP_CATEGORIES[record["reason"]] for record in unparsed
        ).items())),
        "parsed": [
            {"source_id": source.source_id, "line_number": event["line_number"],
             "event_type": event["event_type"]}
            for event in events
        ],
        "skipped": [
            {"source_id": source.source_id, "line_number": record["line_number"],
             "reason": record["reason"]}
            for record in unparsed
        ],
        "detections": detections,
    }
    return report, events


def run_case_coverage(
    manifest_path, selected_type, *, evidence=False, correlation=None, timeline=False,
    handoff_dir=None, explain=False,
):
    try:
        sources = load_case_manifest(manifest_path)
    except (OSError, ValueError) as error:
        raise SystemExit(f"Case manifest error: {error}") from None

    if handoff_dir is not None:
        default_year = datetime.now().year
        sources = [
            replace(source, year=default_year) if source.year is None else source
            for source in sources
        ]

    totals = []
    reports = []
    case_events = []
    remaining = MAX_EVIDENCE_CASE_BYTES
    for source in sources:
        try:
            if evidence:
                # Hash and parse the same snapshot, including original line endings and skipped bytes.
                limit = min(MAX_EVIDENCE_SOURCE_BYTES, remaining)
                with source.path.open("rb") as file:
                    data = file.read(limit + 1)
                if len(data) > limit:
                    raise ValueError(f"source exceeds the case evidence byte limit ({limit} bytes)")
                remaining -= len(data)
                report, events = _source_evidence(source, data, selected_type)
                reports.append(report)
                if correlation is not None:
                    case_events.extend(
                        {**event, "source_id": source.source_id}
                        for event in events if timeline or event["service"] == "sshd"
                    )
                continue

            with source.path.open("r") as lines:
                events, unparsed = _parse_lines(
                    lines, selected_type, year=source.year, timezone=source.timezone, case_mode=True,
                )
        except (OSError, ValueError) as error:
            raise SystemExit(f"Cannot process case source {source.source_id!r}: {error}") from None
        totals.append((source.source_id, len(events), len(unparsed)))

    if evidence:
        report = {"service_filter": selected_type, "sources": reports}
        if correlation is not None:
            digests = {source["source_id"]: source["sha256"] for source in reports}
            report["correlation"] = correlate_case_sources(
                case_events, digests, *correlation, explain=explain,
            )
            if timeline:
                report["timeline"] = build_case_timeline(case_events, digests, report["correlation"])
        if handoff_dir is not None:
            try:
                write_case_handoff(handoff_dir, report, sources)
            except OSError as error:
                raise SystemExit(f"Cannot write case handoff: {error}") from None
            print(f"Wrote case.json and handoff.md to {str(handoff_dir)!r}")
            return
        print(json.dumps(report, indent=2))
        return

    print(f"Case parse coverage ({selected_type}):")
    for source_id, parsed, skipped in totals:
        print(f"- {source_id}: {parsed} parsed, {skipped} skipped")


def run_pipeline(args):
    if args.case_compare is not None:
        try:
            comparison = compare_handoffs(*args.case_compare)
        except (OSError, ValueError) as error:
            print(f"Cannot compare case handoffs: {error}", file=sys.stderr)
            raise SystemExit(2) from None
        print(json.dumps(comparison, indent=2))
        if comparison["changed"]:
            raise SystemExit(1)
        return

    if args.case_verify is not None:
        try:
            verification = verify_case_handoff(args.case_verify, args.case_manifest)
        except (OSError, ValueError) as error:
            print(f"Cannot verify case handoff: {error}", file=sys.stderr)
            raise SystemExit(2) from None
        print(json.dumps(verification, indent=2))
        if not verification["verified"]:
            raise SystemExit(1)
        return

    if args.case_manifest is not None:
        timeline = args.case_timeline or args.case_handoff is not None
        correlate = args.case_correlate or args.case_explain or timeline
        correlation = (args.ssh_threshold, args.ssh_window) if correlate else None
        run_case_coverage(
            args.case_manifest, args.type,
            evidence=args.case_evidence or correlate, correlation=correlation,
            timeline=timeline, handoff_dir=args.case_handoff, explain=args.case_explain,
        )
        return

    write_json, write_csv = get_output(args)
    events, unparsed_events = parse_input(
        args.input, args.type, year=args.source_year,
        timezone=args.source_timezone or DEFAULT_SOURCE_TIMEZONE,
    )

    detections = _detect_input(events, args.ssh_threshold, args.ssh_window)
    report = build_summary(
        events,
        len(unparsed_events),
        detections,
        input_file=args.input,
        selected_type=args.type,
        ssh_threshold=args.ssh_threshold,
        ssh_window=args.ssh_window,
    )

    write_outputs(events, unparsed_events, write_json, write_csv)
    if args.export_summary:
        write_summary(report)
    print_summary(report)
