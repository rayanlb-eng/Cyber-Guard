"""Validation and central ingestion for local CyberGuard events."""

import json
import re

from cyberguard.target_lab.event_store import insert_event

EVENT_TYPE_PATTERN = re.compile(r"^[a-z][a-z0-9_]{1,63}$")
SOURCE_PATTERN = re.compile(r"^[a-zA-Z0-9_.-]{1,64}$")
MAX_DESCRIPTION_LENGTH = 500
MAX_METADATA_BYTES = 16_384


def collect_event(event_type, source, description, metadata=None):
    """Validate, normalize, persist, and immediately analyze a local event."""
    event_type = _required_string(event_type, "event_type", 64)
    source = _required_string(source, "source", 64)
    description = _required_string(description, "description", MAX_DESCRIPTION_LENGTH)
    if not EVENT_TYPE_PATTERN.fullmatch(event_type):
        raise ValueError("event_type must use lowercase letters, digits, and underscores.")
    if not SOURCE_PATTERN.fullmatch(source):
        raise ValueError("source contains unsupported characters.")
    if metadata is None:
        metadata = {}
    if not isinstance(metadata, dict):
        raise ValueError("metadata must be a JSON object.")
    try:
        serialized_metadata = json.dumps(metadata, ensure_ascii=False, allow_nan=False)
    except (TypeError, ValueError) as error:
        raise ValueError("metadata must contain valid JSON values.") from error
    if len(serialized_metadata.encode("utf-8")) > MAX_METADATA_BYTES:
        raise ValueError(f"metadata must be at most {MAX_METADATA_BYTES} bytes.")

    event_id = insert_event(event_type, source, description, metadata)
    from cyberguard.detection.engine import analyze_event

    analyze_event(event_id)
    return event_id


def _required_string(value, label, maximum):
    if not isinstance(value, str):
        raise ValueError(f"{label} must be text.")
    normalized = value.strip()
    if not normalized:
        raise ValueError(f"{label} cannot be empty.")
    if len(normalized) > maximum:
        raise ValueError(f"{label} must be at most {maximum} characters.")
    return normalized
