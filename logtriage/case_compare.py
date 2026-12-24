from collections import Counter
from datetime import datetime
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from logtriage.case_report import load_case_report, recorded_sources
from logtriage.schema import GAP_CATEGORIES


SETTING_NAMES = (
    "per_source_ssh_threshold", "per_source_ssh_window_seconds",
    "ssh_followup_seconds", "timeline_context_seconds",
)
RULES = {"ssh_brute_force", "ssh_success_after_failures"}


def _require(condition, section):
    if not condition:
        raise ValueError(f"invalid {section} in case JSON")


def _field(record, name, kind):
    _require(isinstance(record, dict) and isinstance(record.get(name), kind), name)
    return record[name]


def _count(record, name):
    value = record.get(name)
    _require(type(value) is int and value >= 0, name)
    return value


def _reference(entry, sources):
    source_id = _field(entry, "source_id", str)
    number = _count(entry, "line_number")
    _require(source_id in sources and number > 0, "source-line reference")
    return {"source_id": source_id, "line_number": number}


def _line_key(ref):
    return ref["source_id"], ref["line_number"]


def _changes(before, after, key_name):
    return [
        {key_name: key, "before": before.get(key), "after": after.get(key)}
        for key in sorted(before.keys() | after.keys())
        if before.get(key) != after.get(key)
    ]


def _settings(report, sources):
    settings = _field(report, "settings", dict)
    correlation = _field(report, "correlation", dict)
    service_filter = _field(report, "service_filter", str)
    _require(service_filter in {"all", "sshd", "sudo", "cron"}, "service filter")
    timestamps = _field(settings, "source_timestamps", dict)
    _require(timestamps.keys() == sources.keys(), "source timestamp settings")
    result = {
        "service_filter": service_filter,
        **{name: _count(settings, name) for name in SETTING_NAMES},
        **{name: _count(correlation, name) for name in ("ssh_threshold", "ssh_window_seconds")},
    }
    per_source = {}
    for source_id, stamp in timestamps.items():
        zone = _field(stamp, "timezone", str)
        year = _count(stamp, "year")
        try:
            ZoneInfo(zone)
        except (ValueError, ZoneInfoNotFoundError):
            raise ValueError("invalid source timezone in case JSON") from None
        _require(1 <= year <= 9999, "source year")
        per_source[source_id] = {"year": year, "timezone": zone}
    return result, per_source


def _coverage(source, sources):
    states = {}
    reasons = Counter()
    for field in ("parsed", "skipped"):
        for row in _field(source, field, list):
            ref = _reference(row, sources)
            line = ref["line_number"]
            _require(ref["source_id"] == source["source_id"] and line not in states, "coverage line")
            state = "parsed"
            if field == "skipped":
                state = _field(row, "reason", str)
                _require(state in GAP_CATEGORIES, "skip reason")
                reasons[state] += 1
            states[line] = state
    totals = _field(source, "totals", dict)
    parsed = _count(totals, "events_parsed")
    skipped = _count(totals, "lines_skipped")
    _require(skipped == sum(reasons.values()) and parsed + skipped == len(states), "coverage totals")
    return {"events_parsed": parsed, "lines_skipped": skipped,
            "skipped_by_reason": dict(sorted(reasons.items()))}, states


def _timestamp(finding, name):
    try:
        stamp = datetime.fromisoformat(_field(finding, name, str))
    except ValueError:
        raise ValueError(f"invalid {name} timestamp in case JSON") from None
    _require(stamp.tzinfo is not None, "finding timestamp")
    return stamp.isoformat()


def _findings(report, sources):
    findings = {}
    groups = [(None, _field(_field(report, "correlation", dict), "detections", list))]
    groups.extend((source_id, _field(source, "detections", list))
                  for source_id, source in sources.items())
    for scope, rows in groups:
        for finding in rows:
            rule = _field(finding, "rule", str)
            _require(rule in RULES, "finding rule")
            source_ip = _field(finding, "source_ip", str)
            context = []
            for field in ("target_hosts", "usernames"):
                names = _field(finding, field, list)
                _require(all(isinstance(name, str) for name in names), "finding context")
                context.append(tuple(sorted(names)))
            refs = []
            accepted = []
            for entry in _field(finding, "evidence", list):
                ref = _reference(entry, sources)
                event_type = _field(entry, "event_type", str)
                _require(event_type in {"Accepted", "Failed", "pam_authentication_failure_aggregate"},
                         "finding evidence event type")
                if event_type == "Accepted" and "duplicate_of" not in entry:
                    accepted.append(_line_key(ref))
                ref.update(event_type=event_type, contributed_attempts=_count(entry, "contributed_attempts"))
                if "duplicate_of" in entry:
                    ref["duplicate_of"] = _reference(entry["duplicate_of"], sources)
                refs.append(ref)
            row = {
                "rule": rule, "source_id": scope,
                "failed_attempts": _count(finding, "failed_attempts"),
                "first_seen": _timestamp(finding, "first_seen"),
                "last_seen": _timestamp(finding, "last_seen"),
                "evidence": sorted(refs, key=_line_key),
            }
            overlap = finding.get("overlap_uncertain", False)
            _require(type(overlap) is bool, "finding uncertainty")
            row["overlap_uncertain"] = overlap
            if rule == "ssh_success_after_failures":
                _require(len(accepted) == 1, "accepted login reference")
                row["success_timestamp"] = _timestamp(finding, "success_timestamp")
                identity = (scope or "", rule, accepted[0])
            else:
                identity = (scope or "", rule, (source_ip, *context) if scope is None else (source_ip,))
            _require(identity not in findings, "duplicate finding identity")
            findings[identity] = row, (source_ip, *context)
    return findings


def _finding_changes(before, after):
    changes = []
    for key in sorted(before.keys() | after.keys()):
        previous, previous_context = before.get(key, (None, None))
        current, current_context = after.get(key, (None, None))
        context_changed = (
            previous is not None and current is not None and previous_context != current_context
        )
        if previous != current or context_changed:
            change = {"before": previous, "after": current}
            if context_changed:
                change["context_changed"] = True
            changes.append(change)
    return changes


def _uncertainty(report, sources):
    correlation = report["correlation"]
    return {
        key: sorted(
            (_reference(entry, sources) for entry in _field(correlation, key, list)), key=_line_key,
        )
        for key in ("possible_overlap", "conflicting_timestamps")
    }


def compare_handoffs(before_path, after_path):
    before, after = load_case_report(before_path), load_case_report(after_path)
    old, new = recorded_sources(before), recorded_sources(after)
    added, removed = sorted(new.keys() - old.keys()), sorted(old.keys() - new.keys())
    common = old.keys() & new.keys()
    digest_changes = _changes(
        {key: old[key]["sha256"] for key in common},
        {key: new[key]["sha256"] for key in common},
        "source_id",
    )
    old_settings, old_timestamps = _settings(before, old)
    new_settings, new_timestamps = _settings(after, new)
    old_order, new_order = ([key for key in sources if key in common] for sources in (old, new))
    if old_order != new_order:
        old_settings["source_order"], new_settings["source_order"] = old_order, new_order
    coverage = []
    for source_id in sorted(old.keys() | new.keys()):
        previous, previous_lines = _coverage(old[source_id], old) if source_id in old else (None, {})
        current, current_lines = _coverage(new[source_id], new) if source_id in new else (None, {})
        lines = _changes(previous_lines, current_lines, "line_number")
        if previous != current or lines:
            coverage.append({"source_id": source_id, "before": previous, "after": current, "lines": lines})
    findings = _finding_changes(_findings(before, old), _findings(after, new))
    sources = {
        "added": [{"source_id": key, "sha256": new[key]["sha256"]} for key in added],
        "removed": [{"source_id": key, "sha256": old[key]["sha256"]} for key in removed],
    }
    configuration = {
        "analysis": _changes(old_settings, new_settings, "setting"),
        "source_timestamps": _changes(
            {key: old_timestamps[key] for key in common},
            {key: new_timestamps[key] for key in common},
            "source_id",
        ),
    }
    uncertainty = _changes(_uncertainty(before, old), _uncertainty(after, new), "kind")
    return {
        "changed": any((*sources.values(), *configuration.values(), digest_changes,
                        coverage, findings, uncertainty)),
        "sources": sources,
        "inputs": digest_changes,
        "configuration": configuration,
        "coverage": coverage,
        "findings": findings,
        "uncertainty": uncertainty,
    }
