import json
import re
from hashlib import sha256

from logtriage.case_handoff import SCHEMA_VERSION
from logtriage.case_manifest import SOURCE_ID, _unique_json_object, load_case_manifest


SHA256_HEX = re.compile(r"[0-9a-f]{64}")


def _recorded_digests(report_path):
    if not report_path.is_file():
        raise ValueError("case JSON must be an existing regular file")
    data = json.loads(report_path.read_text(encoding="utf-8"), object_pairs_hook=_unique_json_object)
    if (not isinstance(data, dict) or type(data.get("schema_version")) is not int
            or data["schema_version"] != SCHEMA_VERSION):
        raise ValueError("unsupported case JSON schema version")
    sources = data.get("sources")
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
        recorded[source_id] = digest
    return recorded


def _file_digest(path):
    digest = sha256()
    with path.open("rb") as file:
        for chunk in iter(lambda: file.read(64 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def verify_case_handoff(report_path, manifest_path):
    recorded = _recorded_digests(report_path)
    local = {
        source.source_id: source.path
        for source in load_case_manifest(manifest_path, allow_missing=True)
    }

    results = []
    for source_id, expected in recorded.items():
        result = {"source_id": source_id, "expected_sha256": expected}
        if source_id not in local:
            result.update(status="missing", reason="absent_from_manifest")
        else:
            try:
                actual = _file_digest(local[source_id])
            except FileNotFoundError:
                result.update(status="missing", reason="file_not_found")
            except OSError as error:
                raise OSError(f"cannot read source {source_id!r}: {error.strerror}") from error
            else:
                result.update(status="match" if actual == expected else "altered", actual_sha256=actual)
        results.append(result)

    results.extend({"source_id": source_id, "status": "unexpected"} for source_id in local
                   if source_id not in recorded)
    return {"verified": all(row["status"] == "match" for row in results), "sources": results}
