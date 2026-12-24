import json
import shutil
import subprocess
import sys
from pathlib import Path

import pytest


ROOT = Path(__file__).resolve().parents[1]
FIXTURE = ROOT / "tests" / "fixtures" / "case_correlation"


def _cli(cwd, *args):
    return subprocess.run(
        [sys.executable, str(ROOT / "triage.py"), *args],
        cwd=cwd, capture_output=True, text=True,
    )


def _save(cwd, manifest, name, *options):
    result = _cli(
        cwd, "--case-manifest", str(manifest), "--case-handoff", name,
        "--ssh-threshold", "2", *options,
    )
    assert result.returncode == 0, result.stderr
    return cwd / name / "case.json"


@pytest.fixture
def case(tmp_path):
    sources = tmp_path / "sources"
    shutil.copytree(FIXTURE, sources)
    return sources / "manifest.json"


def test_case_compare_same_report_has_no_differences(tmp_path, case):
    before = _save(tmp_path, case, "before")
    original = before.read_bytes()
    result = _cli(tmp_path, "--case-compare", str(before), str(before))
    assert result.returncode == 0, result.stderr
    assert json.loads(result.stdout) == {
        "changed": False,
        "sources": {"added": [], "removed": []},
        "inputs": [],
        "configuration": {"analysis": [], "source_timestamps": []},
        "coverage": [], "findings": [], "uncertainty": [],
    }
    assert before.read_bytes() == original
    assert not (tmp_path / "outputs").exists()

    older = json.loads(original)
    for source in older["sources"]:
        source.pop("skipped_by_category")
    legacy = tmp_path / "older.json"
    legacy.write_text(json.dumps(older))
    result = _cli(tmp_path, "--case-compare", str(legacy), str(before))
    assert result.returncode == 0, result.stderr


def test_case_compare_timezone_change_with_identical_source_bytes(tmp_path, case):
    before = _save(tmp_path, case, "before")
    corrected = case.with_name("manifest_utc.json")
    after = _save(tmp_path, corrected, "after")
    result = _cli(tmp_path, "--case-compare", str(before), str(after))
    assert result.returncode == 1, result.stderr
    diff = json.loads(result.stdout)
    assert diff["changed"] is True
    assert diff["sources"] == {"added": [], "removed": []}
    assert diff["inputs"] == diff["coverage"] == []
    assert diff["configuration"] == {
        "analysis": [],
        "source_timestamps": [
            {"source_id": key, "before": {"year": 2026, "timezone": "Asia/Tokyo"},
             "after": {"year": 2026, "timezone": "UTC"}}
            for key in ("auth", "mirror")
        ],
    }
    finding, = diff["findings"]
    assert finding["before"]["rule"] == "ssh_success_after_failures"
    assert finding["before"]["failed_attempts"] == 2
    assert finding["after"] is None
    assert _cli(tmp_path, "--case-compare", str(before), str(after)).stdout == result.stdout


def test_case_compare_separates_membership_digests_settings_and_gaps(tmp_path, case):
    before = _save(tmp_path, case, "before")
    manifest = json.loads(case.read_text())
    manifest["sources"] = [s for s in manifest["sources"] if s["id"] != "mirror"]
    manifest["sources"][0]["year"] = 2027
    manifest["sources"].append({"id": "extra", "path": "extra.log", "year": 2026, "timezone": "UTC"})
    case.write_text(json.dumps(manifest))
    journal = case.parent / "logins.log"
    with journal.open("a") as file:
        file.write("2026-09-20T10:00:24+00:00 case-vm custom: synthetic private payload\n")
    (case.parent / "extra.log").write_text("synthetic private payload\n")
    after = _save(tmp_path, case, "after")
    result = _cli(tmp_path, "--case-compare", str(before), str(after))
    assert result.returncode == 1, result.stderr
    diff = json.loads(result.stdout)
    assert [row["source_id"] for row in diff["sources"]["added"]] == ["extra"]
    assert [row["source_id"] for row in diff["sources"]["removed"]] == ["mirror"]
    assert [row["source_id"] for row in diff["inputs"]] == ["journal"]
    assert diff["configuration"]["source_timestamps"][0]["after"]["year"] == 2027
    gaps = {row["source_id"]: row for row in diff["coverage"]}
    assert gaps["mirror"]["after"] is None
    assert gaps["extra"]["before"] is None
    assert gaps["journal"]["lines"] == [{"line_number": 6, "before": None, "after": "unknown_service"}]
    assert diff["findings"][0]["after"] is None
    assert "synthetic private payload" not in result.stdout


def test_case_compare_reports_analysis_settings_without_duplicating_findings(tmp_path, case):
    before = _save(tmp_path, case, "before")
    result = _cli(
        tmp_path, "--case-manifest", str(case), "--case-handoff", "after",
        "--ssh-threshold", "1",
    )
    assert result.returncode == 0, result.stderr
    compared = _cli(tmp_path, "--case-compare", str(before), str(tmp_path / "after" / "case.json"))
    assert compared.returncode == 1, compared.stderr
    diff = json.loads(compared.stdout)
    assert diff["inputs"] == diff["coverage"] == []
    assert diff["configuration"]["analysis"] == [{"setting": "ssh_threshold", "before": 2, "after": 1}]
    assert diff["findings"] == []


def test_case_compare_matches_updated_finding_by_accepted_line(tmp_path, case):
    before = _save(tmp_path, case, "before")
    failures = case.parent / "failures.log"
    first = failures.read_text().splitlines()[0]
    with failures.open("a") as file:
        file.write(first.replace("19:00:00", "19:00:15") + "\n")
    after = _save(tmp_path, case, "after")
    result = _cli(tmp_path, "--case-compare", str(before), str(after))
    assert result.returncode == 1, result.stderr
    change, added = json.loads(result.stdout)["findings"]
    assert change["before"]["failed_attempts"] == 2
    assert change["after"]["failed_attempts"] == 3
    assert added["before"] is None
    assert added["after"]["success_timestamp"] == "2026-09-20T10:05:11+00:00"



def test_case_compare_rejects_bad_reports_and_conflicting_flags(tmp_path, case):
    valid = _save(tmp_path, case, "before")
    invalid = tmp_path / "bad.json"
    data = json.loads(valid.read_text())
    for change in ({"schema_version": 2}, {"settings": None}, {"sources": []}):
        invalid.write_text(json.dumps({**data, **change}))
        result = _cli(tmp_path, "--case-compare", str(valid), str(invalid))
        assert result.returncode == 2
        assert "Cannot compare case handoffs" in result.stderr
        assert not result.stdout
    result = _cli(tmp_path, "--case-compare", str(valid), str(valid), "--case-manifest", str(case))
    assert result.returncode == 2
    assert not result.stdout
