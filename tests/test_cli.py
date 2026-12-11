import argparse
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
