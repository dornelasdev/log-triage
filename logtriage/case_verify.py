from hashlib import sha256

from logtriage.case_manifest import load_case_manifest
from logtriage.case_report import load_case_report, recorded_sources


def _file_digest(path):
    digest = sha256()
    with path.open("rb") as file:
        for chunk in iter(lambda: file.read(64 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def verify_case_handoff(report_path, manifest_path):
    recorded = recorded_sources(load_case_report(report_path))
    local = {
        source.source_id: source.path
        for source in load_case_manifest(manifest_path, allow_missing=True)
    }

    results = []
    for source_id, source in recorded.items():
        expected = source["sha256"]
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
