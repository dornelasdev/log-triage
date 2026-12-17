from bisect import bisect_left, bisect_right
from collections import defaultdict
from datetime import datetime, timedelta, timezone

from logtriage.detection import _line_key


CONTEXT_WINDOW_SECONDS = 60
CONTEXT_SERVICES = {"sudo", "CRON", "cron", "crond"}


def _utc(value):
    return datetime.fromisoformat(value).astimezone(timezone.utc)


def _context_by_account(events, digests):
    snapshots = defaultdict(list)
    for event in events:
        if event["service"] in CONTEXT_SERVICES:
            identity = (digests[event["source_id"]], event["line_number"])
            snapshots[identity].append((_utc(event["iso_timestamp"]), event))

    by_account = defaultdict(list)
    for copies in snapshots.values():
        # A conflicting timestamp cannot reliably place this line in context.
        if len({timestamp for timestamp, _ in copies}) != 1:
            continue
        timestamp, event = copies[0]
        by_account[event["hostname"], event["username"]].append((timestamp, event))
    for records in by_account.values():
        records.sort(key=lambda record: (record[0], _line_key(record[1])))
    return by_account


def _timeline_entry(timestamp, event, role):
    return {
        "timestamp_utc": timestamp.isoformat(),
        "source_id": event["source_id"],
        "line_number": event["line_number"],
        "service": event["service"],
        "event_type": event["event_type"],
        "role": role,
    }


def build_case_timeline(events, digests, correlation):
    findings = correlation["detections"]
    if not findings:
        return []

    by_line = {_line_key(event): event for event in events}
    by_account = _context_by_account(events, digests)
    uncertain = {_line_key(reference) for reference in correlation["possible_overlap"]}
    margin = timedelta(seconds=CONTEXT_WINDOW_SECONDS)
    timeline = []
    for index, finding in enumerate(findings, start=1):
        entries = []
        for reference in finding["evidence"]:
            key = _line_key(reference)
            event = by_line[key]
            count = reference["contributed_attempts"]
            if "duplicate_of" in reference:
                role = "duplicate"
            elif key in uncertain:
                role = "possible_overlap"
            elif count:
                role = "counted_failure"
            elif event["event_type"] == "Accepted":
                role = "accepted_login"
            else:
                role = "corroborating"

            timestamp = _utc(event["iso_timestamp"])
            entry = _timeline_entry(timestamp, event, role)
            entry["contributed_attempts"] = count
            if role == "duplicate":
                entry["duplicate_of"] = reference["duplicate_of"]
            entries.append((timestamp, entry))

        # Case correlation already scopes each finding to one host/account pair.
        context_key = (finding["target_hosts"][0], finding["usernames"][0])
        context = by_account.get(context_key, ())
        start = _utc(finding["first_seen"]) - margin
        end = _utc(finding.get("success_timestamp", finding["last_seen"])) + margin
        left = bisect_left(context, start, key=lambda record: record[0])
        right = bisect_right(context, end, key=lambda record: record[0])
        for timestamp, event in context[left:right]:
            entries.append((timestamp, _timeline_entry(timestamp, event, "context")))

        entries.sort(key=lambda record: (record[0], _line_key(record[1])))
        timeline.append({
            "finding_index": index,
            "entries": [entry for _, entry in entries],
        })

    return timeline
