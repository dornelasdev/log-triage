from logtriage.case_manifest import load_case_manifest
from logtriage.cli import get_output
from logtriage.config import DEFAULT_SOURCE_TIMEZONE
from logtriage.detection import detect_ssh_brute_force, detect_ssh_success_after_failures
from logtriage.parsers.header import parse_log_line, regex_timestamp
from logtriage.router import route_message
from logtriage.summary import build_summary, print_summary
from logtriage.writers import write_outputs, write_summary


def parse_input(input_path, selected_type, *, year=None, timezone=DEFAULT_SOURCE_TIMEZONE):
    unparsed_events = []
    events = []

    with open(input_path, "r") as file:
        for line_number, line in enumerate(file, start=1):
            line = line.strip()
            if not line:
                continue

            if not regex_timestamp.match(line):
                unparsed_events.append({
                    "line": line,
                    "reason": "invalid_timestamp",
                    "service_guess": None,
                })
                continue

            parsed_header = parse_log_line(line, year=year, tz_name=timezone)
            if parsed_header is None:
                unparsed_events.append({
                    "line": line,
                    "reason": "header_no_match",
                    "service_guess": None,
                })
                continue

            parsed_message, skip_reason = route_message(
                parsed_header["service"],
                parsed_header["message"],
                selected_type,
            )

            if parsed_message is None:
                unparsed_events.append({
                    "line": line,
                    "reason": skip_reason,
                    "service_guess": parsed_header["service"],
                })
                continue

            event = {**parsed_header, **parsed_message, "line_number": line_number}
            events.append(event)

    return events, unparsed_events


def run_case_coverage(manifest_path, selected_type):
    try:
        sources = load_case_manifest(manifest_path)
    except (OSError, ValueError) as error:
        raise SystemExit(f"Case manifest error: {error}") from None

    totals = []
    for source in sources:
        try:
            events, unparsed = parse_input(
                source.path, selected_type, year=source.year, timezone=source.timezone,
            )
        except (OSError, ValueError) as error:
            raise SystemExit(f"Cannot process case source {source.source_id!r}: {error}") from None
        totals.append((source.source_id, len(events), len(unparsed)))

    print(f"Case parse coverage ({selected_type}):")
    for source_id, parsed, skipped in totals:
        print(f"- {source_id}: {parsed} parsed, {skipped} skipped")


def run_pipeline(args):
    if args.case_manifest is not None:
        run_case_coverage(args.case_manifest, args.type)
        return

    write_json, write_csv = get_output(args)
    events, unparsed_events = parse_input(
        args.input, args.type, year=args.source_year,
        timezone=args.source_timezone or DEFAULT_SOURCE_TIMEZONE,
    )

    detections = detect_ssh_brute_force(
        events,
        threshold=args.ssh_threshold,
        window_seconds=args.ssh_window,
    )
    detections.extend(detect_ssh_success_after_failures(
        events,
        threshold=args.ssh_threshold,
        window_seconds=args.ssh_window,
    ))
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
