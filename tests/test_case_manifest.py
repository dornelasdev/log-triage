import json
import subprocess
import sys
from datetime import datetime
from hashlib import sha256
from pathlib import Path

import pytest

from logtriage.case_manifest import load_case_manifest
from logtriage.pipeline import parse_input
from triage import main


PROJECT_ROOT = Path(__file__).resolve().parents[1]
FIXTURE = PROJECT_ROOT / "tests" / "fixtures" / "case_coverage" / "manifest.json"
GAP_FIXTURE = PROJECT_ROOT / "tests" / "fixtures" / "case_gaps" / "manifest.json"


def write_manifest(directory, data):
    manifest = directory / "manifest.json"
    manifest.write_text(json.dumps(data), encoding="utf-8")
    return manifest


def run_case_cli(cwd, manifest, *options):
    return subprocess.run(
        [sys.executable, str(PROJECT_ROOT / "triage.py"), "--case-manifest", str(manifest), *options],
        cwd=cwd,
        capture_output=True,
        text=True,
    )


def test_case_sources_with_different_timestamp_contexts_share_an_instant():
    tokyo, utc = load_case_manifest(FIXTURE)
    legacy, skipped = parse_input(tokyo.path, "all", year=tokyo.year, timezone=tokyo.timezone)
    iso, _ = parse_input(utc.path, "all", year=utc.year, timezone=utc.timezone)

    assert legacy[0]["iso_timestamp"] == "2024-01-01T01:00:00+09:00"
    assert iso[0]["iso_timestamp"] == "2023-12-31T16:00:00+00:00"
    assert datetime.fromisoformat(legacy[0]["iso_timestamp"]) == datetime.fromisoformat(
        iso[0]["iso_timestamp"]
    )
    assert len(skipped) == 1


def test_case_cli_reports_coverage_in_manifest_order_from_another_directory(tmp_path):
    result = run_case_cli(tmp_path, FIXTURE, "-t", "sshd")

    assert result.returncode == 0, result.stderr
    assert result.stdout.splitlines() == [
        "Case parse coverage (sshd):",
        "- tokyo: 1 parsed, 1 skipped",
        "- utc: 1 parsed, 0 skipped",
    ]
    assert not (tmp_path / "outputs").exists()


def test_case_cli_reports_timestamp_format_and_filter_gaps(tmp_path):
    coverage = run_case_cli(tmp_path, GAP_FIXTURE, "-t", "sshd")
    assert coverage.returncode == 0, coverage.stderr
    assert coverage.stdout.splitlines()[-1] == "- auth: 1 parsed, 6 skipped"

    evidence = run_case_cli(tmp_path, GAP_FIXTURE, "-t", "sshd", "--case-evidence")
    assert evidence.returncode == 0, evidence.stderr
    source, = json.loads(evidence.stdout)["sources"]
    assert source["totals"] == {"events_parsed": 1, "lines_skipped": 6}
    assert source["parsed"] == [{"source_id": "auth", "line_number": 2, "event_type": "Failed"}]
    assert source["skipped_by_category"] == {
        "filtered": 1, "invalid_timestamp": 2, "unsupported_format": 3,
    }
    assert source["skipped"] == [
        {"source_id": "auth", "line_number": line_number, "reason": reason}
        for line_number, reason in [
            (1, "invalid_timestamp"), (3, "service_filtered_by_type"), (4, "unknown_service"),
            (5, "message_no_match"), (6, "invalid_timestamp"), (7, "header_no_match"),
        ]
    ]

    destination = tmp_path / "handoff"
    handoff = run_case_cli(tmp_path, GAP_FIXTURE, "-t", "sshd", "--case-handoff", str(destination))
    assert handoff.returncode == 0, handoff.stderr
    case = (destination / "case.json").read_text()
    brief = (destination / "handoff.md").read_text()
    assert json.loads(case)["sources"] == [source]
    assert "Gap categories: `filtered` (1), `invalid_timestamp` (2), `unsupported_format` (3)" in brief
    for output in (coverage.stdout, evidence.stdout, case, brief):
        assert "payload" not in output
        assert "Failed password" not in output
    assert not (tmp_path / "outputs").exists()


def test_case_evidence_uses_original_line_numbers_and_keeps_findings_per_source(tmp_path):
    failure = (
        "2026-09-20T10:00:{second:02d}+00:00 case-vm sshd[2501]: "
        "Failed password for analyst from 203.0.113.10 port 61001 ssh2"
    )
    login = (
        "2026-09-20T10:00:20+00:00 case-vm sshd[2502]: "
        "Accepted password for analyst from 203.0.113.10 port 61002 ssh2"
    )
    auth = "\r\n".join([
        failure.format(second=0), "", "unparsed private fixture text",
        *(failure.format(second=second) for second in range(1, 5)),
        login,
    ]).encode("utf-8")
    journal = (failure.format(second=0) + "\n" + login + "\n").encode("utf-8")
    (tmp_path / "auth.log").write_bytes(auth)
    (tmp_path / "journal.log").write_bytes(journal)
    manifest = write_manifest(tmp_path, {
        "sources": [{"id": name, "path": f"{name}.log"} for name in ("auth", "journal")],
    })

    result = run_case_cli(tmp_path, manifest, "--case-evidence")

    assert result.returncode == 0, result.stderr
    assert result.stdout == run_case_cli(tmp_path, manifest, "--case-evidence").stdout
    for raw_text in ("Failed password", "Accepted password", "unparsed private fixture text"):
        assert raw_text not in result.stdout
    assert not (tmp_path / "outputs").exists()
    auth_report, journal_report = json.loads(result.stdout)["sources"]
    assert auth_report["sha256"] == sha256(auth).hexdigest()
    assert journal_report["sha256"] == sha256(journal).hexdigest()
    assert auth_report["totals"] == {"events_parsed": 6, "lines_skipped": 1}
    assert auth_report["parsed"][0] == {
        "source_id": "auth", "line_number": 1, "event_type": "Failed",
    }
    assert journal_report["parsed"][0] == {
        "source_id": "journal", "line_number": 1, "event_type": "Failed",
    }
    assert auth_report["skipped"] == [
        {"source_id": "auth", "line_number": 3, "reason": "invalid_timestamp"},
    ]
    brute, success = auth_report["detections"]
    assert (brute["rule"], success["rule"]) == ("ssh_brute_force", "ssh_success_after_failures")
    assert brute["failed_attempts"] == success["failed_attempts"] == 5
    expected_failures = [("auth", line_number, 1) for line_number in (1, 4, 5, 6, 7)]
    for alert, expected in [(brute, expected_failures), (success, expected_failures + [("auth", 8, 0)])]:
        assert [
            (ref["source_id"], ref["line_number"], ref["contributed_attempts"])
            for ref in alert["evidence"]
        ] == expected
    assert journal_report["detections"] == []


def test_case_evidence_detects_one_byte_source_change(tmp_path):
    path = tmp_path / "auth.log"
    original = b"unparsed A\n"
    changed = b"unparsed B\n"
    path.write_bytes(original)
    manifest = write_manifest(tmp_path, {"sources": [{"id": "auth", "path": "auth.log"}]})
    before = run_case_cli(tmp_path, manifest, "--case-evidence")
    path.write_bytes(changed)
    after = run_case_cli(tmp_path, manifest, "--case-evidence")

    assert before.returncode == after.returncode == 0
    first, = json.loads(before.stdout)["sources"]
    second, = json.loads(after.stdout)["sources"]
    assert first["sha256"] == sha256(original).hexdigest()
    assert second["sha256"] == sha256(changed).hexdigest()
    assert first["sha256"] != second["sha256"]
    assert first["skipped"] == second["skipped"]


@pytest.mark.parametrize(
    ("source_limit", "case_limit"),
    [(4, 20), (10, 7)],
    ids=["source-limit", "case-limit"],
)
def test_case_evidence_rejects_oversized_input_without_partial_output(
    tmp_path, monkeypatch, capsys, source_limit, case_limit,
):
    (tmp_path / "first.log").write_bytes(b"abcd")
    (tmp_path / "second.log").write_bytes(b"abcde")
    manifest = write_manifest(tmp_path, {
        "sources": [{"id": name, "path": f"{name}.log"} for name in ("first", "second")],
    })
    monkeypatch.setattr("logtriage.pipeline.MAX_EVIDENCE_SOURCE_BYTES", source_limit)
    monkeypatch.setattr("logtriage.pipeline.MAX_EVIDENCE_CASE_BYTES", case_limit)
    monkeypatch.setattr(sys, "argv", ["triage.py", "--case-manifest", str(manifest), "--case-evidence"])
    with pytest.raises(SystemExit, match="case source 'second'.*byte limit"):
        main()
    assert capsys.readouterr().out == ""


def test_case_evidence_requires_manifest(tmp_path):
    result = subprocess.run(
        [sys.executable, str(PROJECT_ROOT / "triage.py"), "--case-evidence"],
        cwd=tmp_path, capture_output=True, text=True,
    )

    assert result.returncode == 2
    assert "--case-evidence requires --case-manifest" in result.stderr


@pytest.mark.parametrize(
    ("field", "value", "message"),
    [
        ("id", "../auth", "invalid ID"),
        ("id", "bad id", "invalid ID"),
        ("id", 1, "invalid ID"),
        ("year", True, "year must be an integer"),
        ("year", "2024", "year must be an integer"),
        ("year", None, "year must be an integer"),
        ("year", 10000, "year must be an integer"),
        ("timezone", None, "invalid IANA timezone"),
        ("timezone", "UTC+9", "invalid IANA timezone"),
        ("path", "../outside.log", "inside the manifest directory"),
        ("path", "/outside.log", "local relative file path"),
        ("path", "https://example.test/auth.log", "local relative file path"),
        ("path", "C:/outside.log", "local relative file path"),
        ("path", ".", "existing regular file"),
        ("path", "missing.log", "existing regular file"),
        ("time_zone", "UTC", "may specify"),
    ],
)
def test_rejects_invalid_source_entries(tmp_path, field, value, message):
    (tmp_path / "auth.log").touch()
    entry = {"id": "auth", "path": "auth.log", field: value}
    manifest = write_manifest(tmp_path, {"sources": [entry]})

    with pytest.raises(ValueError, match=message):
        load_case_manifest(manifest)


def test_rejects_source_symlink_outside_manifest_directory(tmp_path):
    outside = tmp_path / "outside.log"
    outside.touch()
    case = tmp_path / "case"
    case.mkdir()
    (case / "link.log").symlink_to(outside)
    manifest = write_manifest(case, {"sources": [{"id": "auth", "path": "link.log"}]})

    with pytest.raises(ValueError, match="resolves outside"):
        load_case_manifest(manifest)

    result = run_case_cli(tmp_path, manifest, "--case-evidence")

    assert result.returncode != 0
    assert "resolves outside" in result.stderr
    assert result.stdout == ""


@pytest.mark.parametrize(
    ("raw", "message"),
    [
        ("{", "Expecting"),
        ('{"sources":[]}', "non-empty array"),
        ('{"sources":[{"id":"a","id":"b","path":"auth.log"}]}', "duplicate JSON field"),
    ],
)
def test_rejects_malformed_manifests(tmp_path, raw, message):
    manifest = tmp_path / "manifest.json"
    manifest.write_text(raw, encoding="utf-8")

    with pytest.raises(ValueError, match=message):
        load_case_manifest(manifest)


def test_rejects_duplicate_source_ids_before_reading_any_logs(tmp_path):
    (tmp_path / "auth.log").write_bytes(b"\xff")
    entry = {"id": "auth", "path": "auth.log"}
    manifest = write_manifest(tmp_path, {"sources": [entry, entry]})

    result = run_case_cli(tmp_path, manifest)

    assert result.returncode != 0
    assert "duplicate source ID 'auth'" in result.stderr
    assert result.stdout == ""
    assert not (tmp_path / "outputs").exists()


@pytest.mark.parametrize(
    "options",
    [("-i", "auth.log"), ("-o", "json"), ("--source-year", "2024"),
     ("--source-timezone", "UTC"), ("--export-summary",), ("--ssh-threshold", "2"),
     ("--ssh-window", "30")],
)
def test_case_cli_rejects_single_file_options(tmp_path, options):
    result = run_case_cli(tmp_path, FIXTURE, *options)

    assert result.returncode == 2
    assert "--case-manifest" in result.stderr and options[0] in result.stderr
    assert result.stdout == ""
