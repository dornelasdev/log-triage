import json
import subprocess
import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
FIXTURE = ROOT / "tests" / "fixtures" / "case_correlation"


def run_cli(directory, *args):
    return subprocess.run(
        [sys.executable, str(ROOT / "triage.py"), *args],
        cwd=directory,
        capture_output=True,
        text=True,
    )


def test_handoff_matches_timeline_and_replays_byte_for_byte(tmp_path):
    inputs = tmp_path / "inputs"
    inputs.mkdir()
    manifest = json.loads((FIXTURE / "timeline.json").read_text())
    for source in manifest["sources"]:
        name = source["path"]
        (inputs / name).write_bytes((FIXTURE / name).read_bytes())
    with (inputs / "activity.log").open("a", encoding="utf-8") as file:
        file.write("synthetic skipped private token\n")
    manifest_path = inputs / "manifest.json"
    manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
    args = ("--case-manifest", str(manifest_path), "--ssh-threshold", "2")
    first, second = tmp_path / "first", tmp_path / "second"
    for destination in (first, second):
        result = run_cli(tmp_path, *args, "--case-handoff", str(destination))
        assert result.returncode == 0, result.stderr

    for name in ("case.json", "handoff.md"):
        assert (first / name).read_bytes() == (second / name).read_bytes()
        content = (first / name).read_text()
        for raw in ("Failed password", "COMMAND=", "/usr/bin/", "synthetic skipped private token"):
            assert raw not in content
    assert not (tmp_path / "outputs").exists()

    case = json.loads((first / "case.json").read_text())
    assert case["schema_version"] == 1
    assert case["settings"]["source_timestamps"]["auth"] == {
        "year": 2026, "timezone": "Asia/Tokyo",
    }
    assert case["coverage"][3] == {
        "source_id": "activity", "skipped_by_reason": {"invalid_timestamp": 1},
    }
    timeline = run_cli(tmp_path, *args, "--case-timeline")
    assert timeline.returncode == 0, timeline.stderr
    assert {key: case[key] for key in ("service_filter", "sources", "correlation", "timeline")} == (
        json.loads(timeline.stdout)
    )

    parsed_refs = {
        (entry["source_id"], entry["line_number"])
        for source in case["sources"] for entry in source["parsed"]
    }
    finding, = case["correlation"]["detections"]
    entries = case["timeline"][0]["entries"]
    assert all((entry["source_id"], entry["line_number"]) in parsed_refs for entry in entries)
    assert sum(entry.get("contributed_attempts", 0) for entry in entries) == finding["failed_attempts"]
    brief = (first / "handoff.md").read_text()
    assert "Evidence references: `auth:1`, `auth:2`, `journal:1`." in brief
    assert "Nearby context: `activity:1`, `activity:4`." in brief
    assert "Confirmed copies with zero credit: `mirror:1`, `mirror:2`." in brief
    assert "invalid_timestamp" in brief

    retry = run_cli(tmp_path, *args, "--case-handoff", str(first))
    assert retry.returncode != 0
    assert "Cannot write case handoff" in retry.stderr
    for name in ("case.json", "handoff.md"):
        assert (first / name).read_bytes() == (second / name).read_bytes()


def test_handoff_retains_overlap_uncertainty(tmp_path):
    failure = (FIXTURE / "failures.log").read_text().splitlines()[0] + "\n"
    (tmp_path / "auth.log").write_text(failure)
    (tmp_path / "journal.log").write_text("\n" + failure)
    sources = [
        {"id": name, "path": f"{name}.log", "year": 2026, "timezone": "Asia/Tokyo"}
        for name in ("auth", "journal")
    ]
    manifest = tmp_path / "manifest.json"
    manifest.write_text(json.dumps({"sources": sources}))
    destination = tmp_path / "handoff"
    result = run_cli(
        tmp_path, "--case-manifest", str(manifest), "--case-handoff", str(destination),
        "--ssh-threshold", "2",
    )
    assert result.returncode == 0, result.stderr
    case = json.loads((destination / "case.json").read_text())
    assert case["correlation"]["detections"][0]["overlap_uncertain"] is True
    assert {entry["role"] for entry in case["timeline"][0]["entries"]} == {"possible_overlap"}
    assert "Evidence with possible overlap: `auth:1`, `journal:2`." in (
        destination / "handoff.md"
    ).read_text()


def test_handoff_requires_manifest(tmp_path):
    result = run_cli(tmp_path, "--case-handoff", "handoff")
    assert result.returncode == 2
    assert "--case-handoff requires --case-manifest" in result.stderr
    assert not (tmp_path / "handoff").exists()
