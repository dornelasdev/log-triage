import json
import shutil
import subprocess
import sys
from pathlib import Path

import pytest


ROOT = Path(__file__).resolve().parents[1]
FIXTURE = ROOT / "tests" / "fixtures" / "case_review"


def run_cli(directory, *args):
    return subprocess.run(
        [sys.executable, str(ROOT / "triage.py"), *args],
        cwd=directory, capture_output=True, text=True,
    )


@pytest.fixture
def saved_handoff(tmp_path):
    case = tmp_path / "sources"
    shutil.copytree(FIXTURE, case)
    manifest = case / "manifest.json"
    result = run_cli(
        tmp_path, "--case-manifest", str(manifest), "--case-handoff", "handoff",
    )
    assert result.returncode == 0, result.stderr
    return manifest, tmp_path / "handoff" / "case.json"


def verify(directory, handoff, *options):
    manifest, report = handoff
    return run_cli(directory, "--case-manifest", str(manifest), "--case-verify", str(report), *options)


def test_case_verify_reports_exact_source_statuses(tmp_path, saved_handoff):
    manifest, report = saved_handoff
    original_report = report.read_bytes()
    result = verify(tmp_path, saved_handoff)
    assert result.returncode == 0, result.stderr
    data = json.loads(result.stdout)
    assert data["verified"] is True
    assert [row["status"] for row in data["sources"]] == ["match"] * 4
    assert all(row["expected_sha256"] == row["actual_sha256"] for row in data["sources"])

    auth = manifest.parent / "auth.log"
    contents = auth.read_bytes()
    auth.write_bytes(contents.replace(b"61001", b"61009"))
    result = verify(tmp_path, saved_handoff)
    assert result.returncode == 1, result.stderr
    data = json.loads(result.stdout)
    assert data["verified"] is False
    assert [row["status"] for row in data["sources"]] == ["altered", "match", "match", "match"]
    assert data["sources"][0]["expected_sha256"] != data["sources"][0]["actual_sha256"]

    auth.unlink()
    result = verify(tmp_path, saved_handoff)
    assert result.returncode == 1, result.stderr
    data = json.loads(result.stdout)
    assert [row["status"] for row in data["sources"]] == ["missing", "match", "match", "match"]
    assert data["sources"][0]["reason"] == "file_not_found"
    assert "actual_sha256" not in data["sources"][0]
    assert "Failed password" not in result.stdout
    assert report.read_bytes() == original_report
    assert not (tmp_path / "outputs").exists()


def test_case_verify_checks_source_ids_in_both_directions(tmp_path, saved_handoff):
    manifest, _ = saved_handoff
    data = json.loads(manifest.read_text())
    data["sources"][0]["id"] = "new_auth"
    manifest.write_text(json.dumps(data))
    result = verify(tmp_path, saved_handoff)
    assert result.returncode == 1, result.stderr
    rows = json.loads(result.stdout)["sources"]
    assert rows[0]["status"] == "missing" and rows[0]["reason"] == "absent_from_manifest"
    assert rows[-1] == {"source_id": "new_auth", "status": "unexpected"}


def test_case_verify_rejects_escape_even_for_missing_path(tmp_path, saved_handoff):
    manifest, _ = saved_handoff
    (manifest.parent / "outside.log").symlink_to(tmp_path / "missing.log")
    data = json.loads(manifest.read_text())
    data["sources"][0]["path"] = "outside.log"
    manifest.write_text(json.dumps(data))
    result = verify(tmp_path, saved_handoff)
    assert result.returncode == 2
    assert "resolves outside" in result.stderr
    assert result.stdout == ""


@pytest.mark.parametrize(
    "change",
    [
        {"schema_version": 2},
        {"sources": []},
        {"sources": [{"source_id": "auth", "sha256": "not-a-digest"}]},
        {"sources": [{"source_id": "auth", "sha256": "a" * 64}] * 2},
    ],
)
def test_case_verify_rejects_invalid_recorded_digests(tmp_path, saved_handoff, change):
    _, report = saved_handoff
    data = json.loads(report.read_text())
    report.write_text(json.dumps({**data, **change}))
    result = verify(tmp_path, saved_handoff)
    assert result.returncode == 2
    assert "Cannot verify case handoff" in result.stderr
    assert result.stdout == ""


def test_case_verify_needs_manifest_and_rejects_analysis_flags(tmp_path, saved_handoff):
    result = run_cli(tmp_path, "--case-verify", "case.json")
    assert result.returncode == 2
    assert "--case-verify requires --case-manifest" in result.stderr
    result = verify(tmp_path, saved_handoff, "--case-explain")
    assert result.returncode == 2
    assert "--case-verify cannot be combined with analysis options" in result.stderr
