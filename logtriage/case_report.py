import json
import re

from logtriage.case_handoff import SCHEMA_VERSION
from logtriage.case_manifest import SOURCE_ID, _unique_json_object


SHA256_HEX = re.compile(r"[0-9a-f]{64}")


def load_case_report(path):
    if not path.is_file():
        raise ValueError("case JSON must be an existing regular file")
    report = json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=_unique_json_object)
    if (not isinstance(report, dict) or type(report.get("schema_version")) is not int
            or report["schema_version"] != SCHEMA_VERSION):
        raise ValueError("unsupported case JSON schema version")
    return report


def recorded_sources(report):
    sources = report.get("sources")
    if not isinstance(sources, list) or not sources:
        raise ValueError("case JSON must record at least one source")
    recorded = {}
    for source in sources:
        if not isinstance(source, dict):
            raise ValueError("invalid source entry in case JSON")
        source_id = source.get("source_id")
        digest = source.get("sha256")
        if not isinstance(source_id, str) or SOURCE_ID.fullmatch(source_id) is None:
            raise ValueError("invalid source ID in case JSON")
        if source_id in recorded:
            raise ValueError(f"duplicate source ID {source_id!r} in case JSON")
        if not isinstance(digest, str) or SHA256_HEX.fullmatch(digest) is None:
            raise ValueError(f"invalid SHA-256 digest for source {source_id!r}")
        recorded[source_id] = source
    return recorded
