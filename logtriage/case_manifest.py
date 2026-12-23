import json
import re
from dataclasses import dataclass
from pathlib import Path
from stat import S_ISREG
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from logtriage.config import DEFAULT_SOURCE_TIMEZONE


SOURCE_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,63}")
SOURCE_FIELDS = {"id", "path", "year", "timezone"}


@dataclass(frozen=True)
class CaseSource:
    source_id: str
    path: Path
    year: int | None
    timezone: str


def _unique_json_object(pairs):
    fields = {}
    for key, value in pairs:
        if key in fields:
            raise ValueError(f"duplicate JSON field {key!r}")
        fields[key] = value
    return fields


def _resolve_source_path(value, root, *, allow_missing=False):
    if not isinstance(value, str) or not value.strip() or "\0" in value:
        raise ValueError("path must be a non-empty local relative file path")
    path = Path(value)
    if path.is_absolute() or ":" in value or "\\" in value:
        raise ValueError("path must be a local relative file path")
    if ".." in path.parts:
        raise ValueError("path must stay inside the manifest directory (no '..')")

    try:
        resolved = (root / path).resolve()
        if not resolved.is_relative_to(root):
            raise ValueError("path resolves outside the manifest directory")
        try:
            mode = resolved.stat().st_mode
        except FileNotFoundError:
            if allow_missing:
                return resolved
            raise ValueError("path must name an existing regular file") from None
        if not S_ISREG(mode):
            raise ValueError("path must name an existing regular file")
    except (OSError, RuntimeError) as error:
        raise ValueError(f"cannot resolve path {value!r}: {error}") from error
    return resolved


def load_case_manifest(manifest_path, *, allow_missing=False):
    # Anchor paths to the directory containing the manifest, not the current working directory.
    if not manifest_path.is_file():
        raise ValueError("manifest must be an existing regular file")
    root = manifest_path.parent.resolve()
    data = json.loads(manifest_path.read_text(encoding="utf-8"), object_pairs_hook=_unique_json_object)
    if not isinstance(data, dict) or set(data) != {"sources"}:
        raise ValueError("manifest must be a JSON object with a 'sources' field")
    if not isinstance(data["sources"], list) or not data["sources"]:
        raise ValueError("'sources' must be a non-empty array")

    sources = []
    seen_ids = set()
    for index, entry in enumerate(data["sources"], start=1):
        if not isinstance(entry, dict) or not {"id", "path"} <= entry.keys() <= SOURCE_FIELDS:
            raise ValueError(f"source {index} requires 'id' and 'path' and may specify 'year' and 'timezone'")
        source_id = entry["id"]
        if not isinstance(source_id, str) or SOURCE_ID.fullmatch(source_id) is None:
            raise ValueError(f"source {index} has an invalid ID")
        if source_id in seen_ids:
            raise ValueError(f"duplicate source ID {source_id!r}")
        seen_ids.add(source_id)

        year = entry.get("year")
        if "year" in entry and (type(year) is not int or not 1 <= year <= 9999):
            raise ValueError(f"source {source_id!r}: year must be an integer between 1 and 9999")
        timezone = entry.get("timezone", DEFAULT_SOURCE_TIMEZONE)
        try:
            if not isinstance(timezone, str):
                raise ValueError("timezone must be a string")
            ZoneInfo(timezone)
        except (ValueError, ZoneInfoNotFoundError) as error:
            raise ValueError(f"source {source_id!r}: invalid IANA timezone {timezone!r}") from error

        try:
            path = _resolve_source_path(entry["path"], root, allow_missing=allow_missing)
        except ValueError as error:
            raise ValueError(f"source {source_id!r}: {error}") from error
        sources.append(CaseSource(source_id, path, year, timezone))

    return sources
