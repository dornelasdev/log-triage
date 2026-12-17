import argparse
import csv
import json
import subprocess
import sys
from datetime import datetime
from pathlib import Path

import pytest

from logtriage.cli import get_args, positive_int


PROJECT_ROOT = Path(__file__).resolve().parents[1]


def test_positive_int_accepts_positive_values():
    assert positive_int("5") == 5


def test_positive_int_rejects_zero():
    with pytest.raises(argparse.ArgumentTypeError, match="value must be a positive integer"):
        positive_int("0")


def test_get_args_reads_summary_and_detection_options(monkeypatch):
    monkeypatch.setattr(sys, "argv", [
        "triage.py",
        "-o", "json",
        "--export-summary",
        "--ssh-threshold", "3",
        "--ssh-window", "30",
    ])

    args = get_args()

    assert args.export_summary is True
    assert args.ssh_threshold == 3
    assert args.ssh_window == 30


@pytest.mark.parametrize(
    ("flag", "value", "error"),
    [
        ("--source-year", "0", "source year must be between 1 and 9999"),
        ("--source-year", "10000", "source year must be between 1 and 9999"),
        ("--source-timezone", "Invalid/Zone", "unknown IANA timezone"),
    ],
)
def test_rejects_invalid_source_timestamp_options(monkeypatch, capsys, flag, value, error):
    monkeypatch.setattr(sys, "argv", ["triage.py", flag, value])

    with pytest.raises(SystemExit) as exc:
        get_args()

    assert exc.value.code == 2
    assert error in capsys.readouterr().err


def test_cli_normalizes_legacy_and_iso_ssh_failures_to_same_instant(tmp_path):
    fixture = PROJECT_ROOT / "tests" / "fixtures" / "ssh_source_timestamps.log"
    subprocess.run(
        [
            sys.executable, str(PROJECT_ROOT / "triage.py"),
            "-i", str(fixture), "-o", "json",
            "--source-year", "2024", "--source-timezone", "Asia/Tokyo",
            "--ssh-threshold", "2", "--ssh-window", "1", "--export-summary",
        ],
        cwd=tmp_path,
        check=True,
    )

    output_dir = tmp_path / "outputs"
    legacy, iso = json.loads((output_dir / "parsed_events.json").read_text())

    assert legacy["timestamp"] == "Jan  1 01:00:00"
    assert legacy["iso_timestamp"] == "2024-01-01T01:00:00+09:00"
    assert iso["iso_timestamp"] == iso["timestamp"] == "2023-12-31T16:00:00+00:00"
    assert datetime.fromisoformat(legacy["iso_timestamp"]) == datetime.fromisoformat(
        iso["iso_timestamp"]
    )

    report = json.loads((output_dir / "summary.json").read_text())
    assert report["totals"] == {"events_parsed": 2, "lines_skipped": 0}
    alert, = report["detections"]
    assert alert["failed_attempts"] == 2


def test_cli_exports_line_references_for_counted_and_overlapping_evidence(tmp_path):
    overlap = PROJECT_ROOT / "tests" / "fixtures" / "ssh_pam_overlap.log"
    fixture = tmp_path / "ssh_evidence.log"
    fixture.write_text("\nunsupported test line\n" + overlap.read_text())
    subprocess.run(
        [
            sys.executable, str(PROJECT_ROOT / "triage.py"),
            "-i", str(fixture), "-o", "both", "--ssh-threshold", "2", "--export-summary",
        ],
        cwd=tmp_path,
        check=True,
    )

    output_dir = tmp_path / "outputs"
    report = json.loads((output_dir / "summary.json").read_text())
    assert report["input_file"] == str(fixture)
    assert report["totals"] == {"events_parsed": 3, "lines_skipped": 1}
    alert, = report["detections"]
    assert alert["failed_attempts"] == 2
    assert alert["evidence"] == [
        {"line_number": 3, "event_type": "Failed", "contributed_attempts": 1},
        {"line_number": 4, "event_type": "Failed", "contributed_attempts": 1},
        {
            "line_number": 5,
            "event_type": "pam_authentication_failure_aggregate",
            "contributed_attempts": 0,
        },
    ]

    events = json.loads((output_dir / "parsed_events.json").read_text())
    assert [event["line_number"] for event in events] == [3, 4, 5]
    assert all("source_id" not in event for event in events)
    assert json.loads((output_dir / "unparsed_events.json").read_text()) == [
        {"line": "unsupported test line", "reason": "invalid_timestamp", "service_guess": None},
    ]
    with (output_dir / "unparsed_events.csv").open(newline="") as unparsed_csv:
        assert csv.DictReader(unparsed_csv).fieldnames == ["line", "reason", "service_guess"]
    with (output_dir / "parsed_events.csv").open(newline="") as parsed_csv:
        assert [row["line_number"] for row in csv.DictReader(parsed_csv)] == ["3", "4", "5"]


@pytest.mark.parametrize("include_failures", [False, True], ids=["disconnect-only", "mixed"])
def test_cli_exports_preauth_disconnects_as_context(tmp_path, include_failures):
    fixtures = PROJECT_ROOT / "tests" / "fixtures"
    input_text = (fixtures / "ssh_preauth_disconnects.log").read_text()
    if include_failures:
        input_text += (fixtures / "ssh_pam_overlap.log").read_text()
    fixture = tmp_path / "ssh_context.log"
    fixture.write_text(input_text)

    subprocess.run(
        [
            sys.executable, str(PROJECT_ROOT / "triage.py"),
            "-i", str(fixture), "-o", "both", "-t", "sshd",
            "--ssh-threshold", "2", "--ssh-window", "60", "--export-summary",
        ],
        cwd=tmp_path,
        check=True,
    )

    output_dir = tmp_path / "outputs"
    events = json.loads((output_dir / "parsed_events.json").read_text())
    report = json.loads((output_dir / "summary.json").read_text())
    assert report["totals"] == {
        "events_parsed": 6 if include_failures else 3,
        "lines_skipped": 0,
    }
    assert report["by_event_type"]["ssh_preauth_disconnect"] == 3
    expected_context = [
        (1, "203.0.113.10", "61001", "analyst", None),
        (2, "2001:db8::10", "61002", "guest", "invalid"),
        (3, "203.0.113.10", "61003", None, None),
    ]
    assert [
        (
            event["line_number"], event["source_ip"], event["source_port"],
            event["username"], event["user_validity"],
        )
        for event in events if event["event_type"] == "ssh_preauth_disconnect"
    ] == expected_context
    with (output_dir / "parsed_events.csv").open(newline="") as parsed_csv:
        assert [
            row["line_number"] for row in csv.DictReader(parsed_csv)
            if row["event_type"] == "ssh_preauth_disconnect"
        ] == ["1", "2", "3"]

    if include_failures:
        alert, = report["detections"]
        assert alert["failed_attempts"] == 2
        assert alert["evidence_counts"] == {"explicit": 2}
        assert [
            (ref["line_number"], ref["contributed_attempts"]) for ref in alert["evidence"]
        ] == [(4, 1), (5, 1), (6, 0)]
    else:
        assert report["detections"] == []


def test_cli_correlates_accepted_login_with_deduplicated_failure_evidence(tmp_path):
    fixture = PROJECT_ROOT / "tests" / "fixtures" / "ssh_success_after_failures.log"
    result = subprocess.run(
        [
            sys.executable, str(PROJECT_ROOT / "triage.py"),
            "-i", str(fixture), "-o", "json", "--ssh-threshold", "2",
            "--ssh-window", "60", "--export-summary",
        ],
        cwd=tmp_path,
        capture_output=True,
        text=True,
        check=True,
    )

    report = json.loads((tmp_path / "outputs" / "summary.json").read_text())
    assert report["totals"] == {"events_parsed": 6, "lines_skipped": 0}
    brute_force, success = report["detections"]
    assert brute_force["rule"] == "ssh_brute_force"
    assert success["rule"] == "ssh_success_after_failures"
    assert brute_force["failed_attempts"] == success["failed_attempts"] == 2
    assert success["evidence_counts"] == {"explicit": 2}
    assert success["target_hosts"] == ["ubuntu-vm"]
    assert success["usernames"] == ["analyst"]
    assert success["success_timestamp"] == "2026-09-20T10:01:00+00:00"
    assert [
        (ref["line_number"], ref["event_type"], ref["contributed_attempts"])
        for ref in success["evidence"]
    ] == [
        (1, "Accepted", 0), (2, "Failed", 1),
        (3, "pam_authentication_failure_aggregate", 0), (4, "Failed", 1),
    ]
    assert "SSH brute-force alerts: 1" in result.stdout
    assert "SSH success-after-failures alerts: 1" in result.stdout
