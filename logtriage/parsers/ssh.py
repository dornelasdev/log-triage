import ipaddress
import re


ssh_message_pattern = re.compile(
    r"^(?P<event_type>Accepted|Failed) password for "
    r"(?:(?P<user_validity>invalid) user )?"
    r"(?P<username>\S+) "
    r"from (?P<source_ip>\S+) "
    r"port (?P<source_port>\d+) "
    r"(?P<protocol>\S+)$"
)

ssh_session_opened_pattern = re.compile(
    r"^pam_unix\(sshd:session\): session opened for user "
    r"(?P<username>\S+)\(uid=(?P<uid>\d+)\) by "
    r"(?P<target_user>\S+)\(uid=(?P<target_uid>\d+)\)$"
)

ssh_preauth_disconnect_pattern = re.compile(
    r"^(?:Connection closed by|Disconnected from) "
    r"(?:(?:(?P<user_validity>invalid) user|authenticating user) (?P<username>\S+) )?"
    r"(?P<source_ip>\S+) port (?P<source_port>\d+) \[preauth\]$"
)

ssh_pam_aggregate_failure_pattern = re.compile(
    r"^PAM (?P<failure_count>\d+) more authentication failures?; "
    r"logname=(?P<logname>\S*) "
    r"uid=(?P<uid>\d+) "
    r"euid=(?P<euid>\d+) "
    r"tty=(?P<tty>\S*) "
    r"ruser=(?P<ruser>\S*) "
    r"rhost=(?P<source_ip>\S+)\s+"
    r"user=(?P<username>\S+)$"
)


def parse_message_ssh(str_message):
    match = ssh_message_pattern.match(str_message)
    if match:
        user_validity = match.group("user_validity") or "valid"

        try:
            ipaddress.ip_address(match.group("source_ip"))
        except ValueError:
            return None

        return {
            "event_type": match.group("event_type"),
            "user_validity": user_validity,
            "username": match.group("username"),
            "source_ip": match.group("source_ip"),
            "source_port": match.group("source_port"),
            "protocol": match.group("protocol"),
        }

    match = ssh_session_opened_pattern.match(str_message)
    if match:
        return {
            "event_type": "ssh_session_opened",
            "user_validity": None,
            "username": match.group("username"),
            "source_ip": None,
            "source_port": None,
            "protocol": None,
            "uid": match.group("uid"),
            "target_user": match.group("target_user"),
        }

    match = ssh_preauth_disconnect_pattern.match(str_message)
    if match:
        source_ip = match.group("source_ip")
        try:
            ipaddress.ip_address(source_ip)
        except ValueError:
            return None

        return {
            "event_type": "ssh_preauth_disconnect",
            "user_validity": match.group("user_validity"),
            "username": match.group("username"),
            "source_ip": source_ip,
            "source_port": match.group("source_port"),
        }

    match = ssh_pam_aggregate_failure_pattern.match(str_message)
    if match:
        failure_count = int(match.group("failure_count"))
        if failure_count <= 0:
            return None

        try:
            ipaddress.ip_address(match.group("source_ip"))
        except ValueError:
            return None

        return {
            "event_type": "pam_authentication_failure_aggregate",
            "user_validity": None,
            "username": match.group("username"),
            "source_ip": match.group("source_ip"),
            "source_port": None,
            "protocol": None,
            "failure_count": failure_count,
            "logname": match.group("logname"),
            "uid": match.group("uid"),
            "euid": match.group("euid"),
            "tty": match.group("tty"),
            "ruser": match.group("ruser"),
            "rhost": match.group("source_ip"),
        }

    return None
