"""Small serialisation, id and hashing helpers shared by the db modules."""

from __future__ import annotations

import hashlib
import json
import uuid
from datetime import datetime, timezone
from typing import Any

_JSON_COLUMNS = {"metrics_json", "cbom_json", "payload_json", "verification_json", "raw_json",
                 "tier2_preconditions_json"}


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def new_id() -> str:
    return uuid.uuid4().hex[:12]


def _dump(value: Any) -> Any:
    if value is None or isinstance(value, str):
        return value
    if hasattr(value, "model_dump"):
        value = value.model_dump(mode="json")
    return json.dumps(value, default=str)


def _load(value: Any, default: Any = None) -> Any:
    if value is None or value == "":
        return default
    try:
        return json.loads(value)
    except (TypeError, ValueError):
        return default


def _enum_value(value: Any) -> Any:
    return value.value if hasattr(value, "value") else value


def _hash_api_key(raw_key: str) -> str:
    return hashlib.sha256(raw_key.encode("utf-8")).hexdigest()
