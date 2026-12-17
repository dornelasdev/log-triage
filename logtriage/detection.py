from bisect import bisect_left
from collections import defaultdict
from datetime import datetime, timedelta
import ipaddress


EXPLICIT_FAILURE = "Failed"
PAM_AGGREGATE_FAILURE = "pam_authentication_failure_aggregate"
SSH_SUCCESS_FOLLOWUP_SECONDS = 300


def _event_context(event):
    return (
        event.get("hostname"),
        event.get("username"),
    )


def _failure_context(event):
    return (*_event_context(event), event.get("source_id"))


def _line_key(event):
    return (event.get("source_id") or "", event["line_number"])


def _line_reference(event, count):
    reference = {
        "line_number": event["line_number"],
        "event_type": event["event_type"],
        "contributed_attempts": count,
    }
    if "source_id" in event:
        reference["source_id"] = event["source_id"]
    return reference


def _same_time_window(first, second, window):
    return abs(first - second) <= window


def _ssh_source_and_time(event):
    source_ip = event.get("source_ip")
    timestamp = event.get("iso_timestamp")
    if not source_ip or not timestamp:
        return None

    try:
        return str(ipaddress.ip_address(source_ip)), datetime.fromisoformat(timestamp)
    except (TypeError, ValueError):
        return None


def _deduplicate_aggregate_sessions(aggregates, window):
    """Keep the strongest aggregate and the suppressed summaries in each group."""
    sessions = defaultdict(list)

    for timestamp, event, count in sorted(aggregates, key=lambda item: item[0]):
        key = (*_failure_context(event), event.get("pid") or None)
        scoped_sessions = sessions[key]
        if (
            not scoped_sessions
            or timestamp - scoped_sessions[-1]["last_seen"] > window
        ):
            scoped_sessions.append({
                "last_seen": timestamp,
                "aggregate": (timestamp, event, count),
                "suppressed": [],
            })
            continue

        current_session = scoped_sessions[-1]
        current_session["last_seen"] = timestamp
        if count >= current_session["aggregate"][2]:
            current_session["suppressed"].append(current_session["aggregate"][1])
            current_session["aggregate"] = (timestamp, event, count)
        else:
            current_session["suppressed"].append(event)

    return [
        session
        for scoped_sessions in sessions.values()
        for session in scoped_sessions
    ]


def _failure_evidence(events, window):
    explicit_by_ip = defaultdict(list)
    aggregate_by_ip = defaultdict(list)

    for event in events:
        if event.get("service") != "sshd":
            continue

        event_type = event.get("event_type")
        if event_type not in {EXPLICIT_FAILURE, PAM_AGGREGATE_FAILURE}:
            continue

        source_and_time = _ssh_source_and_time(event)
        if source_and_time is None:
            continue
        normalized_ip, parsed_timestamp = source_and_time

        if event_type == EXPLICIT_FAILURE:
            explicit_by_ip[normalized_ip].append((parsed_timestamp, event, 1))
            continue

        failure_count = event.get("failure_count")
        if not isinstance(failure_count, int) or failure_count <= 0:
            continue
        aggregate_by_ip[normalized_ip].append(
            (parsed_timestamp, event, failure_count)
        )

    evidence_by_ip = defaultdict(list)
    corroboration_by_ip = defaultdict(list)
    source_ips = explicit_by_ip.keys() | aggregate_by_ip.keys()

    for source_ip in source_ips:
        explicit = explicit_by_ip[source_ip]
        evidence_by_ip[source_ip].extend(
            (timestamp, event, count, "explicit")
            for timestamp, event, count in explicit
        )

        aggregates = _deduplicate_aggregate_sessions(
            aggregate_by_ip[source_ip],
            window,
        )
        for session in aggregates:
            aggregate_time, aggregate_event, aggregate_count = session["aggregate"]
            aggregate_pid = aggregate_event.get("pid")
            aggregate_context = _failure_context(aggregate_event)
            exact_overlap = 0
            ambiguous_overlap = False
            overlap_lines = set()

            for explicit_time, explicit_event, _ in explicit:
                if _failure_context(explicit_event) != aggregate_context:
                    continue
                if not _same_time_window(explicit_time, aggregate_time, window):
                    continue

                explicit_pid = explicit_event.get("pid")
                if aggregate_pid and explicit_pid:
                    if aggregate_pid != explicit_pid:
                        continue
                    exact_overlap += 1
                else:
                    ambiguous_overlap = True

                if explicit_event.get("line_number") is not None:
                    overlap_lines.add(_line_key(explicit_event))

            inferred_count = max(0, aggregate_count - exact_overlap)
            if ambiguous_overlap:
                inferred_count = 0

            if inferred_count:
                evidence_by_ip[source_ip].append(
                    (
                        aggregate_time,
                        aggregate_event,
                        inferred_count,
                        "pam_aggregate_inferred",
                    )
                )
                supporting_lines = (
                    {_line_key(aggregate_event)} if aggregate_event.get("line_number") is not None
                    else set()
                )
                corroborating_events = session["suppressed"]
            else:
                supporting_lines = overlap_lines
                corroborating_events = [aggregate_event, *session["suppressed"]]

            if supporting_lines and corroborating_events:
                corroboration_by_ip[source_ip].append((supporting_lines, corroborating_events))

    return evidence_by_ip, corroboration_by_ip


def _source_line_evidence(detected_events, corroboration):
    evidence = {}
    for _, event, count, _ in detected_events:
        if event.get("line_number") is not None:
            evidence[_line_key(event)] = _line_reference(event, count)

    counted_lines = set(evidence)
    for supporting_lines, events in corroboration:
        if counted_lines.isdisjoint(supporting_lines):
            continue
        for event in events:
            if event.get("line_number") is not None:
                evidence.setdefault(_line_key(event), _line_reference(event, 0))

    return [evidence[line_number] for line_number in sorted(evidence)]


def _detection_window(threshold, window_seconds):
    if threshold <= 0 or window_seconds <= 0:
        raise ValueError("threshold and window_seconds must be positive")
    return timedelta(seconds=window_seconds)


def _strongest_failure_window(
    attempts, window, earliest_end=None, *, other_than=None, require_multiple_sources=False,
):
    attempts.sort(key=lambda item: item[0])
    left = 0
    current_count = 0
    best_count = 0
    best_start = 0
    best_stop = 0
    sources = defaultdict(int)

    for right, (current_time, event, count, _) in enumerate(attempts):
        current_count += count
        sources[event.get("source_id")] += 1
        while current_time - attempts[left][0] > window:
            current_count -= attempts[left][2]
            source = attempts[left][1].get("source_id")
            sources[source] -= 1
            if not sources[source]:
                del sources[source]
            left += 1

        if earliest_end is not None and current_time < earliest_end:
            continue
        if require_multiple_sources and len(sources) < 2:
            continue
        if other_than is not None and len(sources) == 1 and other_than in sources:
            continue
        if current_count > best_count:
            best_count = current_count
            best_start = left
            best_stop = right + 1

    return attempts[best_start:best_stop], best_count


def _failure_alert(rule, source_ip, detected_events, corroboration, threshold, window_seconds):
    evidence_counts = defaultdict(int)
    for _, _, count, evidence_type in detected_events:
        evidence_counts[evidence_type] += count

    return {
        "rule": rule,
        "severity": "medium",
        "source_ip": source_ip,
        "failed_attempts": sum(evidence_counts.values()),
        "threshold": threshold,
        "window_seconds": window_seconds,
        "first_seen": detected_events[0][0].isoformat(),
        "last_seen": detected_events[-1][0].isoformat(),
        "usernames": sorted({
            event["username"] for _, event, _, _ in detected_events if event.get("username")
        }),
        "target_hosts": sorted({
            event["hostname"] for _, event, _, _ in detected_events if event.get("hostname")
        }),
        "evidence_counts": dict(sorted(evidence_counts.items())),
        "evidence": _source_line_evidence(detected_events, corroboration),
    }


def detect_ssh_brute_force(events, threshold, window_seconds, *, cross_source=False):
    """Return one alert per source IP using its strongest qualifying time window."""
    window = _detection_window(threshold, window_seconds)
    attempts_by_ip, corroboration_by_ip = _failure_evidence(events, window)
    alerts = []

    for source_ip in sorted(attempts_by_ip):
        detected_events, count = _strongest_failure_window(
            attempts_by_ip[source_ip], window, require_multiple_sources=cross_source,
        )
        if count >= threshold:
            alerts.append(_failure_alert(
                "ssh_brute_force", source_ip, detected_events, corroboration_by_ip[source_ip],
                threshold, window_seconds,
            ))

    return alerts


def detect_ssh_success_after_failures(events, threshold, window_seconds, *, cross_source=False):
    """Correlate accepted logins with a preceding failure window in the same context."""
    window = _detection_window(threshold, window_seconds)
    followup = timedelta(seconds=SSH_SUCCESS_FOLLOWUP_SECONDS)
    failures = defaultdict(list)
    successes = {}

    for event in events:
        event_type = event.get("event_type")
        if event.get("service") != "sshd" or event_type not in {
            EXPLICIT_FAILURE, PAM_AGGREGATE_FAILURE, "Accepted",
        }:
            continue
        hostname, username = _event_context(event)
        if not hostname or not username:
            continue
        source_and_time = _ssh_source_and_time(event)
        if source_and_time is None:
            continue
        source_ip, timestamp = source_and_time
        context = (source_ip, hostname, username)

        if event_type == "Accepted":
            key = (
                timestamp, context, event.get("pid"), event.get("source_port"),
                event.get("source_id"),
            )
            successes.setdefault(key, event)
        else:
            failures[context].append((timestamp, event))

    for records in failures.values():
        records.sort(key=lambda record: record[0])

    alerts = []
    for key in sorted(successes, key=lambda key: key[:2]):
        success_time, context, _, _, success_source = key
        source_ip = context[0]
        records = failures.get(context)
        if not records:
            continue

        earliest_end = success_time - followup
        stop = bisect_left(records, success_time, key=lambda record: record[0])
        if not stop or records[stop - 1][0] < earliest_end:
            continue

        # Reconcile the causal prefix so later records cannot change the alert's count.
        attempts, corroboration = _failure_evidence(
            (event for _, event in records[:stop]), window,
        )
        detected_events, count = _strongest_failure_window(
            attempts.get(source_ip, []), window, earliest_end=earliest_end,
            other_than=success_source if cross_source else None,
        )
        if count < threshold:
            continue

        alert = _failure_alert(
            "ssh_success_after_failures", source_ip, detected_events,
            corroboration[source_ip], threshold, window_seconds,
        )
        success = successes[key]
        alert["followup_window_seconds"] = SSH_SUCCESS_FOLLOWUP_SECONDS
        alert["success_timestamp"] = success_time.isoformat()
        if success.get("line_number") is not None:
            alert["evidence"].append(_line_reference(success, 0))
            alert["evidence"].sort(key=_line_key)
        alerts.append(alert)

    return alerts
