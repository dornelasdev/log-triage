import json
import subprocess
import sys
from pathlib import Path

import pytest


ROOT = Path(__file__).resolve().parents[1]
FIXTURE = ROOT / "tests" / "fixtures" / "case_correlation"


def correlate(cwd, manifest, threshold=2):
    result = subprocess.run(
        [
            sys.executable, str(ROOT / "triage.py"), "--case-manifest", str(manifest),
            "--case-correlate", "--ssh-threshold", str(threshold),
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
