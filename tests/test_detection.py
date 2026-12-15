from pathlib import Path

import pytest

from logtriage.detection import detect_ssh_brute_force, detect_ssh_success_after_failures
from logtriage.parsers.header import parse_log_line
from logtriage.parsers.ssh import parse_message_ssh


FIXTURES = Path(__file__).parent / "fixtures"


def ssh_event(timestamp, source_ip="203.0.113.10", event_type="Failed"):
    return {
        "iso_timestamp": timestamp,
        "hostname": "ubuntu-vm",
        "service": "sshd",
        "event_type": event_type,
        "username": "analyst",
        "source_ip": source_ip,
    }


def pam_aggregate_event(timestamp, failure_count, pid=None):
    event = ssh_event(
        timestamp,
        event_type="pam_authentication_failure_aggregate",
    )
    event["failure_count"] = failure_count
    event["pid"] = pid
    return event


def load_ssh_fixture(name):
    events = []
    for line_number, line in enumerate((FIXTURES / name).read_text().splitlines(), start=1):
        header = parse_log_line(line)
        message = parse_message_ssh(header["message"])
        events.append({**header, **message, "line_number": line_number})
    return events


def test_detects_failed_attempts_inside_window():
    events = [
        ssh_event("2026-09-20T10:00:40+00:00"),
        ssh_event("2026-09-20T10:00:00+00:00"),
        ssh_event("2026-09-20T10:00:30+00:00"),
        ssh_event("2026-09-20T10:00:10+00:00"),
        ssh_event("2026-09-20T10:00:20+00:00"),
    ]

    alerts = detect_ssh_brute_force(events, threshold=5, window_seconds=60)

    assert len(alerts) == 1
    assert alerts[0]["source_ip"] == "203.0.113.10"
    assert alerts[0]["failed_attempts"] == 5
    assert alerts[0]["first_seen"] == "2026-09-20T10:00:00+00:00"
    assert alerts[0]["last_seen"] == "2026-09-20T10:00:40+00:00"


def test_does_not_detect_attempts_outside_window():
    events = [
        ssh_event(f"2026-09-20T10:0{minute}:00+00:00")
        for minute in range(5)
    ]

    alerts = detect_ssh_brute_force(events, threshold=5, window_seconds=60)

    assert alerts == []


def test_ignores_successful_ssh_events():
    events = [
        ssh_event("2026-09-20T10:00:00+00:00"),
        ssh_event("2026-09-20T10:00:10+00:00"),
        ssh_event("2026-09-20T10:00:20+00:00", event_type="Accepted"),
    ]

    alerts = detect_ssh_brute_force(events, threshold=3, window_seconds=60)

    assert alerts == []


def test_reports_each_source_ip_separately():
    events = []
    for second in (0, 10, 20):
        events.append(ssh_event(f"2026-09-20T10:00:{second:02d}+00:00"))
        events.append(
            ssh_event(
                f"2026-09-20T10:00:{second:02d}+00:00",
                source_ip="2001:db8::10",
            )
        )

    alerts = detect_ssh_brute_force(events, threshold=3, window_seconds=60)

    assert [alert["source_ip"] for alert in alerts] == [
        "2001:db8::10",
        "203.0.113.10",
    ]


def test_rejects_invalid_detection_settings():
    with pytest.raises(ValueError, match="threshold and window_seconds must be positive"):
        detect_ssh_brute_force([], threshold=0, window_seconds=60)


def test_detects_aggregate_only_fixture():
    events = load_ssh_fixture("ssh_pam_aggregate_only.log")

    alerts = detect_ssh_brute_force(events, threshold=2, window_seconds=60)

    assert len(alerts) == 1
    assert alerts[0]["failed_attempts"] == 2
    assert alerts[0]["evidence_counts"] == {"pam_aggregate_inferred": 2}


def test_deduplicates_aggregate_overlap_fixture():
    events = load_ssh_fixture("ssh_pam_overlap.log")

    alerts = detect_ssh_brute_force(events, threshold=2, window_seconds=60)

    assert len(alerts) == 1
    assert alerts[0]["failed_attempts"] == 2
    assert alerts[0]["evidence_counts"] == {"explicit": 2}


def test_preserves_distinct_attempt_fixture():
    events = load_ssh_fixture("ssh_pam_distinct.log")

    alerts = detect_ssh_brute_force(events, threshold=3, window_seconds=60)

    assert len(alerts) == 1
    assert alerts[0]["failed_attempts"] == 3
    assert alerts[0]["evidence_counts"] == {
        "explicit": 2,
        "pam_aggregate_inferred": 1,
    }
    assert [
        (ref["line_number"], ref["contributed_attempts"]) for ref in alerts[0]["evidence"]
    ] == [(1, 1), (2, 1), (3, 1)]


def test_does_not_sum_repeated_aggregate_for_same_session():
    events = [
        pam_aggregate_event("2026-09-20T10:00:10+00:00", 2, pid="2401"),
        pam_aggregate_event("2026-09-20T10:00:20+00:00", 3, pid="2401"),
    ]

    alerts = detect_ssh_brute_force(events, threshold=4, window_seconds=60)

    assert alerts == []


def test_ambiguous_pid_overlap_is_not_added_to_explicit_failure():
    events = [
        ssh_event("2026-09-20T10:00:00+00:00"),
        pam_aggregate_event("2026-09-20T10:00:10+00:00", 3),
    ]

    alerts = detect_ssh_brute_force(events, threshold=2, window_seconds=60)

    assert alerts == []


def test_nearby_pidless_aggregates_count_only_the_largest_summary():
    events = load_ssh_fixture("ssh_pam_pidless_nearby.log")

    alert, = detect_ssh_brute_force(events, threshold=3, window_seconds=60)

    assert alert["failed_attempts"] == 3
    assert alert["evidence_counts"] == {"pam_aggregate_inferred": 3}
    assert [
        (ref["line_number"], ref["contributed_attempts"]) for ref in alert["evidence"]
    ] == [(1, 0), (2, 3)]
    assert detect_ssh_brute_force(events, threshold=4, window_seconds=60) == []


def test_alert_evidence_omits_summaries_linked_only_to_other_windows():
    events = load_ssh_fixture("ssh_pam_overlap.log")
    events.extend([
        {**ssh_event("2026-09-20T10:05:00+00:00"), "pid": "2401", "line_number": 4},
        {**pam_aggregate_event("2026-09-20T10:05:01+00:00", 1, pid="2401"), "line_number": 5},
    ])

    alert, = detect_ssh_brute_force(events, threshold=2, window_seconds=60)

    assert [ref["line_number"] for ref in alert["evidence"]] == [1, 2, 3]


@pytest.mark.parametrize(
    ("field", "value"),
    [("hostname", "other-vm"), ("username", "other-user")],
)
def test_nearby_pidless_aggregates_keep_distinct_contexts(field, value):
    events = load_ssh_fixture("ssh_pam_pidless_nearby.log")
    events[1][field] = value

    alert, = detect_ssh_brute_force(events, threshold=5, window_seconds=60)

    assert alert["failed_attempts"] == 5


def test_pidless_aggregates_outside_the_window_remain_separate():
    other_user = pam_aggregate_event("2026-09-20T10:00:00+00:00", 2, pid="2401")
    other_user["username"] = "other-user"
    events = [
        pam_aggregate_event("2026-09-20T10:00:00+00:00", 2),
        pam_aggregate_event("2026-09-20T10:01:01+00:00", 3),
        other_user,
    ]

    alert, = detect_ssh_brute_force(events, threshold=4, window_seconds=60)

    assert alert["failed_attempts"] == 4
    assert alert["first_seen"] == "2026-09-20T10:00:00+00:00"


def test_nearby_pidless_aggregates_keep_distinct_source_ips():
    events = load_ssh_fixture("ssh_pam_pidless_nearby.log")
    events[1]["source_ip"] = "203.0.113.11"

    alerts = detect_ssh_brute_force(events, threshold=2, window_seconds=60)

    assert [(alert["source_ip"], alert["failed_attempts"]) for alert in alerts] == [
        ("203.0.113.10", 2),
        ("203.0.113.11", 3),
    ]


@pytest.mark.parametrize(
    "overrides",
    [
        {"hostname": "other-vm"},
        {"username": "guest"},
        {"source_ip": "203.0.113.11"},
        {"iso_timestamp": "2026-09-20T10:00:10+00:00"},
        {"iso_timestamp": "2026-09-20T10:05:11+00:00"},
    ],
    ids=["other-host", "other-account", "other-source", "same-second", "too-late"],
)
def test_success_requires_prior_qualifying_failures_in_the_same_context(overrides):
    events = [
        ssh_event("2026-09-20T10:00:00+00:00"),
        ssh_event("2026-09-20T10:00:10+00:00"),
        {**ssh_event("2026-09-20T10:01:00+00:00", event_type="Accepted"), **overrides},
    ]

    assert detect_ssh_success_after_failures(events, threshold=2, window_seconds=60) == []


def test_success_does_not_pool_failures_from_other_accounts():
    events = [
        ssh_event("2026-09-20T10:00:00+00:00"),
        {**ssh_event("2026-09-20T10:00:10+00:00"), "username": "guest"},
        ssh_event("2026-09-20T10:00:20+00:00", event_type="Accepted"),
    ]

    assert detect_ssh_success_after_failures(events, threshold=2, window_seconds=60) == []


def test_success_uses_recent_window_at_followup_boundary():
    events = [
        pam_aggregate_event("2026-09-20T09:00:00+00:00", 5),
        ssh_event("2026-09-20T10:00:00+00:00"),
        ssh_event("2026-09-20T10:00:10+00:00"),
        ssh_event("2026-09-20T10:05:10+00:00", event_type="Accepted"),
    ]

    alert, = detect_ssh_success_after_failures(events, threshold=2, window_seconds=60)

    assert alert["failed_attempts"] == 2
    assert alert["last_seen"] == "2026-09-20T10:00:10+00:00"


def test_success_excludes_later_pam_evidence_from_same_session():
    events = [
        {**pam_aggregate_event("2026-09-20T10:00:30+00:00", 5, pid="2401"), "line_number": 1},
        {**ssh_event("2026-09-20T10:00:20+00:00", event_type="Accepted"), "line_number": 2},
        {**pam_aggregate_event("2026-09-20T10:00:10+00:00", 2, pid="2401"), "line_number": 3},
    ]

    alert, = detect_ssh_success_after_failures(events, threshold=2, window_seconds=60)

    assert alert["evidence_counts"] == {"pam_aggregate_inferred": 2}
    assert [
        (ref["line_number"], ref["contributed_attempts"]) for ref in alert["evidence"]
    ] == [(2, 0), (3, 2)]
