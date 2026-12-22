import json
import subprocess
import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]


def test_cli_help_groups_options_by_workflow():
    result = subprocess.run(
        [sys.executable, str(ROOT / "triage.py"), "--help"],
        capture_output=True, text=True, check=True,
    )
    _, inputs = result.stdout.split("Input selection:", 1)
    inputs, single_file = inputs.split("Single-file options:", 1)
    single_file, case = single_file.split("Case options:", 1)
    case, shared = case.split("Filtering and SSH detection:", 1)
    assert "--input" in inputs and "--case-manifest" in inputs
    assert "--output" in single_file and "--source-timezone" in single_file
    assert "--case-handoff" in case and "--case-timeline" in case
    assert "--type" in shared and "--ssh-threshold" in shared


def test_guided_case_reports_findings_and_coverage_gaps(tmp_path):
    destination = tmp_path / "case-review"
    subprocess.run(
        [
            sys.executable, str(ROOT / "triage.py"), "--case-manifest",
            str(ROOT / "tests" / "fixtures" / "case_review" / "manifest.json"),
            "--case-handoff", str(destination), "--ssh-threshold", "2",
        ],
        cwd=tmp_path, check=True,
    )

    report = json.loads((destination / "case.json").read_text())
    correlation = report["correlation"]
    assert {finding["rule"] for finding in correlation["detections"]} == {
        "ssh_brute_force", "ssh_success_after_failures",
    }
    assert len(correlation["detections"]) == 2
    for finding in correlation["detections"]:
        assert finding["failed_attempts"] == 2
        assert finding["overlap_uncertain"] is True
        assert {
            (ref["source_id"], ref["line_number"]) for ref in finding["evidence"]
            if ref["contributed_attempts"] > 0
        } == {("auth", 1), ("journal", 1)}
    assert correlation["possible_overlap"] == [
        {"source_id": "auth", "line_number": 1, "event_type": "Failed"},
        {"source_id": "journal", "line_number": 1, "event_type": "Failed"},
    ]
    assert correlation["conflicting_timestamps"] == [
        {"source_id": "legacy_tokyo", "line_number": 1},
        {"source_id": "legacy_utc", "line_number": 1},
    ]
    assert report["sources"][1]["skipped"] == [
        {"source_id": "journal", "line_number": 3, "reason": "unknown_service"},
    ]
    brief = (destination / "handoff.md").read_text()
    assert "`journal:2`" in brief
    assert "Synthetic unparsed event" not in brief
