import json
import subprocess
import sys
from datetime import datetime
from pathlib import Path

import pytest

from logtriage.case_manifest import load_case_manifest
from logtriage.pipeline import parse_input


PROJECT_ROOT = Path(__file__).resolve().parents[1]
FIXTURE = PROJECT_ROOT / "tests" / "fixtures" / "case_coverage" / "manifest.json"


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
