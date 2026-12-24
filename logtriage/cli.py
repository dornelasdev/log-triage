import argparse
from pathlib import Path
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from logtriage.config import (
    DEFAULT_INPUT_FILE,
    DEFAULT_SOURCE_TIMEZONE,
    DEFAULT_SSH_THRESHOLD,
    DEFAULT_SSH_WINDOW_SECONDS,
)


def positive_int(value):
    parsed_value = int(value)
    if parsed_value <= 0:
        raise argparse.ArgumentTypeError("value must be a positive integer")
    return parsed_value


def source_year(value):
    year = int(value)
    if not 1 <= year <= 9999:
        raise argparse.ArgumentTypeError("source year must be between 1 and 9999")
    return year


def source_timezone(value):
    try:
        ZoneInfo(value)
    except (ValueError, ZoneInfoNotFoundError) as error:
        raise argparse.ArgumentTypeError(f"unknown IANA timezone: {value!r}") from error
    return value


def get_args():
    parser = argparse.ArgumentParser(
        description="Triage saved Linux authentication logs and investigate offline cases.",
        epilog="See the README case handoff quickstart for a runnable synthetic example.",
    )
    input_options = parser.add_argument_group("Input selection")
    single_file = parser.add_argument_group("Single-file options")
    case = parser.add_argument_group("Case options")
    shared = parser.add_argument_group("Filtering and SSH detection")

    single_file.add_argument(
        "-o", "--output",
        choices=["json", "csv", "both"],
        help="Select output format: json, csv or both",
    )

    shared.add_argument(
        "-t", "--type",
        choices=["all", "sshd", "sudo", "cron"],
        default="all",
        help="Filter logs by service type",
    )

    inputs = input_options.add_mutually_exclusive_group()
    inputs.add_argument(
        "-i", "--input",
        default=DEFAULT_INPUT_FILE,
        type=Path,
        help="Path to the log file to parse",
    )
    inputs.add_argument(
        "--case-manifest",
        type=Path,
        help="Read a local JSON manifest and print parse coverage per source",
    )
    inputs.add_argument(
        "--case-compare",
        nargs=2,
        type=Path,
        metavar=("BEFORE", "AFTER"),
        help="Compare two saved case.json handoffs offline",
    )
    case.add_argument(
        "--case-evidence",
        action="store_true",
        help="Print source hashes, line references, and per-source findings as JSON",
    )
    case.add_argument(
        "--case-correlate",
        action="store_true",
        help="Print case evidence JSON with SSH findings across saved sources",
    )
    case.add_argument(
        "--case-explain",
        action="store_true",
        help="Include reasons and source-line references for correlation decisions",
    )
    case.add_argument(
        "--case-timeline",
        action="store_true",
        help="Print case correlation JSON with chronological evidence and nearby activity",
    )
    case.add_argument(
        "--case-handoff",
        type=Path,
        metavar="DIRECTORY",
        help="Write case.json and handoff.md to a new directory",
    )
    case.add_argument(
        "--case-verify",
        type=Path,
        metavar="CASE_JSON",
        help="Verify saved handoff digests against the local case manifest",
    )

    single_file.add_argument(
        "--source-year",
        type=source_year,
        metavar="YEAR",
        help="Year for legacy syslog timestamps (default: current local year)",
    )

    single_file.add_argument(
        "--source-timezone",
        type=source_timezone,
        metavar="IANA_ZONE",
        help=f"Timezone for legacy syslog timestamps (default: {DEFAULT_SOURCE_TIMEZONE})",
    )

    single_file.add_argument(
        "--export-summary",
        action="store_true",
        help="Export the terminal summary and detections to outputs/summary.json",
    )

    shared.add_argument(
        "--ssh-threshold",
        type=positive_int,
        help=f"Failed SSH attempts required for detection (default: {DEFAULT_SSH_THRESHOLD})",
    )

    shared.add_argument(
        "--ssh-window",
        type=positive_int,
        metavar="SECONDS",
        help=f"SSH detection window in seconds (default: {DEFAULT_SSH_WINDOW_SECONDS})",
    )

    args = parser.parse_args()
    if args.case_compare is not None and (
        args.output or args.source_year is not None or args.source_timezone or args.export_summary
        or args.type != "all" or args.ssh_threshold is not None or args.ssh_window is not None
        or args.case_evidence or args.case_correlate or args.case_explain or args.case_timeline
        or args.case_handoff is not None or args.case_verify is not None
    ):
        parser.error("--case-compare cannot be combined with analysis or verification options")
    if args.case_evidence and args.case_manifest is None:
        parser.error("--case-evidence requires --case-manifest")
    if args.case_correlate and args.case_manifest is None:
        parser.error("--case-correlate requires --case-manifest")
    if args.case_explain and args.case_manifest is None:
        parser.error("--case-explain requires --case-manifest")
    if args.case_timeline and args.case_manifest is None:
        parser.error("--case-timeline requires --case-manifest")
    if args.case_handoff is not None and args.case_manifest is None:
        parser.error("--case-handoff requires --case-manifest")
    if args.case_verify is not None:
        if args.case_manifest is None:
            parser.error("--case-verify requires --case-manifest")
        if (args.case_evidence or args.case_correlate or args.case_explain or args.case_timeline
                or args.case_handoff is not None or args.type != "all"
                or args.ssh_threshold is not None or args.ssh_window is not None):
            parser.error("--case-verify cannot be combined with analysis options")
    if args.case_manifest is not None:
        single_file_options = {
            "--output": args.output,
            "--source-year": args.source_year,
            "--source-timezone": args.source_timezone,
            "--export-summary": args.export_summary,
        }
        if not (args.case_correlate or args.case_explain or args.case_timeline
                or args.case_handoff is not None):
            single_file_options["--ssh-threshold"] = args.ssh_threshold
            single_file_options["--ssh-window"] = args.ssh_window
        incompatible = [flag for flag, value in single_file_options.items() if value]
        if incompatible:
            parser.error(f"--case-manifest cannot be combined with {', '.join(incompatible)}")

    args.ssh_threshold = args.ssh_threshold or DEFAULT_SSH_THRESHOLD
    args.ssh_window = args.ssh_window or DEFAULT_SSH_WINDOW_SECONDS
    return args


def get_output(args):
    if args.output:
        if args.output == "json":
            return True, False
        if args.output == "csv":
            return False, True
        return True, True

    answer = input("Output format? [json/csv/both]: ").strip().lower()
    if answer == "json":
        return True, False
    if answer == "csv":
        return False, True
    return True, True
