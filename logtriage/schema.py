FIELDNAMES = [
    "timestamp",
    "iso_timestamp",
    "hostname",
    "service",
    "pid",
    "event_type",
    "user_validity",
    "username",
    "source_ip",
    "source_port",
    "protocol",
    "failure_count",
    "message",
    "logname",
    "uid",
    "euid",
    "tty",
    "ruser",
    "rhost",
    "target_user",
    "command",
    "pwd",
    "line_number",
]

UNPARSED_FIELDNAMES = ["line", "reason", "service_guess"]

GAP_CATEGORIES = {
    "invalid_timestamp": "invalid_timestamp",
    "header_no_match": "unsupported_format",
    "unknown_service": "unsupported_format",
    "message_no_match": "unsupported_format",
    "service_filtered_by_type": "filtered",
}
