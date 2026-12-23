import json
import subprocess
import sys
from pathlib import Path

import pytest


ROOT = Path(__file__).resolve().parents[1]
FIXTURE = ROOT / "tests" / "fixtures" / "case_correlation"


def correlate(cwd, manifest, threshold=2, *, timeline=False, explain=False):
    flag = "--case-explain" if explain else "--case-timeline" if timeline else "--case-correlate"
    result = subprocess.run(
        [
            sys.executable, str(ROOT / "triage.py"), "--case-manifest", str(manifest),
            flag, "--ssh-threshold", str(threshold),
        ],
        cwd=cwd,
        capture_output=True,
        text=True,
        check=True,
    )
    return result.stdout


def write_case(directory, logs, *, metadata=None):
    sources = []
    for source_id, contents in logs.items():
        path = directory / f"{source_id}.log"
        path.write_text(contents, encoding="utf-8")
        sources.append({"id": source_id, "path": path.name, **(metadata or {}).get(source_id, {})})
    manifest = directory / "manifest.json"
    manifest.write_text(json.dumps({"sources": sources}), encoding="utf-8")
    return manifest


def failure(second, *, host="case-vm", user="analyst"):
    return (
        f"2026-09-20T10:00:{second:02d}+00:00 {host} sshd[2501]: "
        f"Failed password for {user} from 2001:db8::10 port 61001 ssh2\n"
    )


def test_case_cli_correlates_login_and_deduplicates_confirmed_snapshot_copy(tmp_path):
    output = correlate(tmp_path, FIXTURE / "manifest.json")
    assert output == correlate(tmp_path, FIXTURE / "manifest.json")
    assert "Failed password" not in output
    assert not (tmp_path / "outputs").exists()
    report = json.loads(output)
    auth, mirror, journal = report["sources"]
    assert auth["sha256"] == mirror["sha256"] != journal["sha256"]
    alert, = report["correlation"]["detections"]
    assert alert["rule"] == "ssh_success_after_failures"
    assert alert["failed_attempts"] == 2
    assert alert["success_timestamp"] == "2026-09-20T10:00:20+00:00"
    assert alert["source_ip"] == "2001:db8::10"
    assert alert["overlap_uncertain"] is False
    assert [
        (ref["source_id"], ref["line_number"], ref["contributed_attempts"])
        for ref in alert["evidence"]
    ] == [("auth", 1, 1), ("auth", 2, 1), ("journal", 1, 0), ("mirror", 1, 0), ("mirror", 2, 0)]
    assert alert["evidence"][3]["duplicate_of"] == {"source_id": "auth", "line_number": 1}
    assert json.loads(correlate(tmp_path, FIXTURE / "manifest.json", threshold=3))[
        "correlation"
    ]["detections"] == []


def test_case_cli_reports_ambiguous_overlap_without_collapsing_distinct_snapshots(tmp_path):
    manifest = write_case(tmp_path, {"auth": failure(0), "journal": "\n" + failure(0)})
    correlation = json.loads(correlate(tmp_path, manifest))["correlation"]

    alert, = correlation["detections"]
    assert alert["rule"] == "ssh_brute_force"
    assert alert["failed_attempts"] == 2
    assert alert["overlap_uncertain"] is True
    assert correlation["possible_overlap"] == [
        {"source_id": "auth", "line_number": 1, "event_type": "Failed"},
        {"source_id": "journal", "line_number": 2, "event_type": "Failed"},
    ]


def test_case_cli_counts_distinct_failures_across_sources(tmp_path):
    manifest = write_case(tmp_path, {"auth": failure(0), "journal": failure(10)})
    correlation = json.loads(correlate(tmp_path, manifest))["correlation"]

    alert, = correlation["detections"]
    assert alert["rule"] == "ssh_brute_force"
    assert alert["failed_attempts"] == 2
    assert alert["overlap_uncertain"] is False
    assert {ref["source_id"] for ref in alert["evidence"]} == {"auth", "journal"}


def test_case_cli_requires_success_strictly_after_the_qualifying_burst(tmp_path):
    simultaneous = (FIXTURE / "logins.log").read_text().splitlines()[0].replace(
        "10:00:20", "10:00:10",
    )
    manifest = write_case(tmp_path, {
        "auth": failure(0) + failure(10), "journal": simultaneous + "\n",
    })

    assert json.loads(correlate(tmp_path, manifest))["correlation"]["detections"] == []


@pytest.mark.parametrize(
    "other", [failure(10, host="other-vm"), failure(10, user="guest"),
              failure(10).replace("10:00:10", "10:01:01")],
    ids=["different-host", "different-account", "outside-window"],
)
def test_case_cli_does_not_pool_incompatible_failures(tmp_path, other):
    manifest = write_case(tmp_path, {"auth": failure(0), "journal": other})
    assert json.loads(correlate(tmp_path, manifest))["correlation"]["detections"] == []


def test_case_cli_excludes_snapshot_copies_with_conflicting_timestamps(tmp_path):
    legacy = failure(0).replace("2026-09-20T10:00:00+00:00", "Sep 20 10:00:00")
    manifest = write_case(
        tmp_path, {"auth": legacy, "mirror": legacy},
        metadata={"auth": {"year": 2026, "timezone": "UTC"},
                  "mirror": {"year": 2026, "timezone": "Asia/Tokyo"}},
    )
    correlation = json.loads(correlate(tmp_path, manifest))["correlation"]
    assert correlation["detections"] == []
    assert correlation["conflicting_timestamps"] == [
        {"source_id": "auth", "line_number": 1}, {"source_id": "mirror", "line_number": 1},
    ]


def test_case_cli_surfaces_cross_source_pam_overlap(tmp_path):
    pam = (
        "2026-09-20T10:00:10+00:00 case-vm sshd[2501]: PAM 2 more authentication failures; "
        "logname= uid=0 euid=0 tty=ssh ruser= rhost=2001:db8::10 user=analyst\n"
    )
    manifest = write_case(tmp_path, {"auth": failure(0), "journal": pam})
    correlation = json.loads(correlate(tmp_path, manifest))["correlation"]

    alert, = correlation["detections"]
    assert alert["failed_attempts"] == 3
    assert alert["overlap_uncertain"] is True
    assert [ref["contributed_attempts"] for ref in alert["evidence"]] == [1, 2]
    explained = json.loads(correlate(tmp_path, manifest, explain=True))["correlation"]
    explanation = explained.pop("explanations")
    assert explained == correlation
    assert [row["reason"] for row in explanation["findings"][0]["evidence"]] == [
        "explicit_password_failure", "inferred_pam_failures",
    ]
    assert explanation["possible_overlap"][0]["reasons"] == [
        {"reason": "nearby_pam_failure", "examples": [{"source_id": "journal", "line_number": 1}]},
    ]


def test_case_cli_explains_guided_case_without_changing_correlation(tmp_path):
    manifest = FIXTURE.parent / "case_review" / "manifest.json"
    output = correlate(tmp_path, manifest, explain=True)
    assert output == correlate(tmp_path, manifest, explain=True)
    assert "Failed password" not in output and "Synthetic unparsed event" not in output
    report = json.loads(output)
    explanation = report["correlation"].pop("explanations")
    assert report == json.loads(correlate(tmp_path, manifest))

    assert explanation["possible_overlap"][0] == {
        "source_id": "auth", "line_number": 1,
        "reasons": [{"reason": "matching_password_event",
                     "examples": [{"source_id": "journal", "line_number": 1}]}],
    }
    assert explanation["excluded"] == [{
        "reason": "same_snapshot_line_different_timestamps",
        "records": [
            {"source_id": "legacy_utc", "line_number": 1, "timestamp": "2026-09-20T10:00:05+00:00"},
            {"source_id": "legacy_tokyo", "line_number": 1, "timestamp": "2026-09-20T10:00:05+09:00"},
        ],
    }]
    followup = explanation["findings"][1]
    assert followup["finding_index"] == 2
    assert [(ref["reason"], ref["contributed_attempts"], ref["overlap_uncertain"])
            for ref in followup["evidence"]] == [
        ("explicit_password_failure", 1, True),
        ("explicit_password_failure", 1, True),
        ("observed_login", 0, False),
    ]


def test_case_cli_explains_confirmed_mirrors(tmp_path):
    report = json.loads(correlate(tmp_path, FIXTURE / "manifest.json", explain=True))
    finding, = report["correlation"]["explanations"]["findings"]
    mirror_refs = [ref for ref in finding["evidence"] if ref["source_id"] == "mirror"]
    assert len(mirror_refs) == 2
    for line, ref in enumerate(mirror_refs, start=1):
        assert ref["reason"] == "confirmed_snapshot_copy"
        assert ref["contributed_attempts"] == 0
        assert ref["duplicate_of"] == {"source_id": "auth", "line_number": line}


def test_case_cli_timeline_adds_utc_context_without_changing_correlation(tmp_path):
    manifest = FIXTURE / "timeline.json"
    stdout = correlate(tmp_path, manifest, timeline=True)
    assert stdout == correlate(tmp_path, manifest, timeline=True)
    assert not (tmp_path / "outputs").exists()
    assert all(text not in stdout for text in ("Failed password", "COMMAND=", "/usr/bin/"))

    report = json.loads(stdout)
    timeline, = report.pop("timeline")
    assert report == json.loads(correlate(tmp_path, manifest))
    assert timeline["finding_index"] == 1
    alert, = report["correlation"]["detections"]
    assert alert["failed_attempts"] == 2
    entries = timeline["entries"]
    assert [
        (row["timestamp_utc"], row["source_id"], row["line_number"], row["role"])
        for row in entries
    ] == [
        ("2026-09-20T10:00:00+00:00", "auth", 1, "counted_failure"),
        ("2026-09-20T10:00:00+00:00", "mirror", 1, "duplicate"),
        ("2026-09-20T10:00:10+00:00", "activity", 1, "context"),
        ("2026-09-20T10:00:10+00:00", "auth", 2, "counted_failure"),
        ("2026-09-20T10:00:10+00:00", "mirror", 2, "duplicate"),
        ("2026-09-20T10:00:20+00:00", "journal", 1, "accepted_login"),
        ("2026-09-20T10:01:20+00:00", "activity", 4, "context"),
    ]
    assert entries[1]["duplicate_of"] == {"source_id": "auth", "line_number": 1}
    assert entries[1]["contributed_attempts"] == 0
    assert all("contributed_attempts" not in row for row in entries if row["role"] == "context")
    assert json.loads(correlate(tmp_path, manifest, threshold=3, timeline=True))["timeline"] == []


def test_case_cli_timeline_retains_possible_overlap_label(tmp_path):
    manifest = write_case(tmp_path, {"auth": failure(0), "journal": "\n" + failure(0)})
    report = json.loads(correlate(tmp_path, manifest, timeline=True))

    alert, = report["correlation"]["detections"]
    assert alert["overlap_uncertain"] is True
    timeline, = report["timeline"]
    assert [
        (row["source_id"], row["line_number"], row["role"], row["contributed_attempts"])
        for row in timeline["entries"]
    ] == [("auth", 1, "possible_overlap", 1), ("journal", 2, "possible_overlap", 1)]


def test_case_cli_timeline_requires_manifest(tmp_path):
    result = subprocess.run(
        [sys.executable, str(ROOT / "triage.py"), "--case-timeline"],
        cwd=tmp_path, capture_output=True, text=True,
    )

    assert result.returncode == 2
    assert "--case-timeline requires --case-manifest" in result.stderr
