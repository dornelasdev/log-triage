from collections import defaultdict
from datetime import timedelta

from logtriage.detection import (
    EXPLICIT_FAILURE,
    PAM_AGGREGATE_FAILURE,
    _line_key,
    _line_reference,
    _ssh_source_and_time,
    detect_ssh_brute_force,
    detect_ssh_success_after_failures,
)


def _potential_overlap(records, window, *, pam=False, examples=None):
    """Return refs with a compatible neighbor in another source, without listing every pair."""
    uncertain = set()
    ordered = sorted(records, key=lambda record: record[0])
    for direction in (ordered, reversed(ordered)):
        recent = defaultdict(list)
        for timestamp, event in direction:
            is_pam = event["event_type"] == PAM_AGGREGATE_FAILURE
            source_id = event["source_id"]
            relevant = recent[True] + recent[False] if is_pam or not pam else recent[True]
            for other_key, time in relevant:
                if other_key[0] != source_id and abs(timestamp - time) <= window:
                    key = _line_key(event)
                    uncertain.add(key)
                    if examples is not None:
                        reason = "nearby_pam_failure" if pam else "matching_password_event"
                        examples[key][reason].add(other_key)
                    else:
                        break
            neighbors = recent[is_pam]
            recent[is_pam] = [(_line_key(event), timestamp)] + [
                (key, time) for key, time in neighbors if key[0] != source_id
            ][:1]
    return uncertain


def _reference(key):
    source_id, line_number = key
    return {"source_id": source_id, "line_number": line_number}


def _finding_explanation(finding, examples):
    decisions = []
    for ref in finding["evidence"]:
        count = ref["contributed_attempts"]
        event_type = ref["event_type"]
        if "duplicate_of" in ref:
            reason = "confirmed_snapshot_copy"
        elif event_type == "Accepted":
            reason = "observed_login"
        elif event_type == PAM_AGGREGATE_FAILURE:
            reason = "inferred_pam_failures" if count else "pam_without_additional_attempts"
        else:
            reason = "explicit_password_failure"
        decisions.append({
            **ref, "reason": reason, "overlap_uncertain": _line_key(ref) in examples,
        })
    return decisions


def correlate_case_sources(events, digests, threshold, window_seconds, *, explain=False):
    """Correlate the existing SSH rules over separate saved snapshots."""
    contexts = defaultdict(list)
    duplicates = defaultdict(list)
    snapshots = defaultdict(list)
    for event in events:
        if event["service"] != "sshd" or event["event_type"] not in {
            EXPLICIT_FAILURE, PAM_AGGREGATE_FAILURE, "Accepted",
        } or not event.get("hostname") or not event.get("username"):
            continue
        source_and_time = _ssh_source_and_time(event)
        if source_and_time is None:
            continue
        source_ip, timestamp = source_and_time
        identity = (digests[event["source_id"]], event["line_number"])
        snapshots[identity].append((source_ip, timestamp, event))

    conflicting_timestamps = []
    conflicts = []
    for copies in snapshots.values():
        if len({timestamp for _, timestamp, _ in copies}) > 1:
            conflicting_timestamps.extend(
                {"source_id": event["source_id"], "line_number": event["line_number"]}
                for _, _, event in copies
            )
            if explain:
                conflicts.append({
                    "reason": "same_snapshot_line_different_timestamps",
                    "records": [
                        {**_reference(_line_key(event)), "timestamp": timestamp.isoformat()}
                        for _, timestamp, event in copies
                    ],
                })
            continue
        source_ip, timestamp, event = copies[0]
        duplicates[_line_key(event)].extend(
            _line_reference(copy, 0) for _, _, copy in copies[1:]
        )
        contexts[(event["hostname"], event["username"], source_ip)].append((timestamp, event))

    detections = []
    uncertain_events = {}
    examples = defaultdict(lambda: defaultdict(set)) if explain else None
    for records in contexts.values():
        if len({event["source_id"] for _, event in records}) < 2:
            continue
        password_records = defaultdict(list)
        failure_records = []
        for timestamp, event in records:
            if event["event_type"] != PAM_AGGREGATE_FAILURE:
                password_records[(
                    event["event_type"], timestamp, event.get("source_port"), event.get("protocol"),
                )].append((timestamp, event))
            if event["event_type"] != "Accepted":
                failure_records.append((timestamp, event))

        uncertain = _potential_overlap(
            failure_records, timedelta(seconds=window_seconds), pam=True, examples=examples,
        )
        for matches in password_records.values():
            uncertain.update(_potential_overlap(matches, timedelta(0), examples=examples))
        uncertain_events.update(
            (_line_key(event), _line_reference(event, 0))
            for _, event in records if _line_key(event) in uncertain
        )

        group = [event for _, event in records]
        for detector in (detect_ssh_brute_force, detect_ssh_success_after_failures):
            for alert in detector(group, threshold, window_seconds, cross_source=True):
                references = alert["evidence"]
                keys = [_line_key(ref) for ref in references]
                alert["overlap_uncertain"] = any(key in uncertain for key in keys)
                for key in keys:
                    references.extend(
                        {**ref, "duplicate_of": {"source_id": key[0], "line_number": key[1]}}
                        for ref in duplicates.get(key, ())
                    )
                references.sort(key=_line_key)
                detections.append(alert)

    report = {
        "ssh_threshold": threshold,
        "ssh_window_seconds": window_seconds,
        "detections": detections,
        "possible_overlap": [
            {"source_id": key[0], "line_number": key[1], "event_type": ref["event_type"]}
            for key, ref in sorted(uncertain_events.items())
        ],
        "conflicting_timestamps": sorted(conflicting_timestamps, key=_line_key),
    }
    if explain:
        report["explanations"] = {
            "findings": [
                {"finding_index": index, "evidence": _finding_explanation(finding, examples)}
                for index, finding in enumerate(detections, start=1)
            ],
            "possible_overlap": [
                {
                    **_reference(key),
                    "reasons": [
                        {"reason": reason, "examples": [_reference(other) for other in sorted(others)]}
                        for reason, others in sorted(reasons.items())
                    ],
                }
                for key, reasons in sorted(examples.items())
            ],
            "excluded": conflicts,
        }
    return report
