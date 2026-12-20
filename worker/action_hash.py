"""Canonical action hashing for immutable approval bindings.

The serialized format is deliberately versioned. Any change to normalization or
serialization semantics must use a new ``FORMAT_VERSION`` value.
"""

from __future__ import annotations

import hashlib
import json
import math
import unicodedata
import uuid
from typing import Any

FORMAT_VERSION = "nabdbot-action-hash-v1"


def _normalize(value: Any) -> Any:
    """Return JSON-compatible data with NFC strings and recursively sorted maps."""
    if value is None or isinstance(value, bool):
        return value
    if isinstance(value, str):
        return unicodedata.normalize("NFC", value)
    if isinstance(value, uuid.UUID):
        return str(value)
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        if not math.isfinite(value):
            raise ValueError("NaN and Infinity are not supported")
        return value
    if isinstance(value, list):
        return [_normalize(item) for item in value]
    if isinstance(value, dict):
        normalized: dict[str, Any] = {}
        for key, item in value.items():
            if not isinstance(key, str):
                raise TypeError("object keys must be strings")
            canonical_key = unicodedata.normalize("NFC", key)
            if canonical_key in normalized:
                raise ValueError("object keys collide after Unicode NFC normalization")
            normalized[canonical_key] = _normalize(item)
        return {key: normalized[key] for key in sorted(normalized)}
    raise TypeError(f"unsupported value for canonical JSON: {type(value).__name__}")


def _id_string(value: Any, *, nullable: bool = False) -> str | None:
    if value is None and nullable:
        return None
    if isinstance(value, uuid.UUID):
        return str(value)
    if isinstance(value, str):
        # Canonicalize UUID spellings while leaving non-UUID identifiers intact.
        try:
            return str(uuid.UUID(value))
        except ValueError:
            return unicodedata.normalize("NFC", value)
    raise TypeError("ID fields must be UUIDs or strings" + (" or None" if nullable else ""))


def compute_action_hash(
    *,
    user_id: Any,
    run_id: Any,
    step_id: Any,
    tool_name: str,
    tool_schema_version: int,
    connector_account_id: Any,
    destination: str | None,
    normalized_arguments: Any,
    idempotency_key: str,
) -> str:
    """Compute lowercase SHA-256 over the versioned approval binding.

    ``idempotency_key`` is bound as ``approval_nonce`` to match the PRD's
    proposed nonce field and prevent replay under another external-action key.
    """
    if not isinstance(tool_name, str):
        raise TypeError("tool_name must be a string")
    if not isinstance(tool_schema_version, int) or isinstance(tool_schema_version, bool):
        raise TypeError("tool_schema_version must be an integer")
    if destination is not None and not isinstance(destination, str):
        raise TypeError("destination must be a string or None")
    if not isinstance(idempotency_key, str):
        raise TypeError("idempotency_key must be a string")

    binding = {
        "canonical_format": FORMAT_VERSION,
        "user_id": _id_string(user_id),
        "run_id": _id_string(run_id),
        "step_id": _id_string(step_id, nullable=True),
        "tool_name": unicodedata.normalize("NFC", tool_name),
        "tool_schema_version": tool_schema_version,
        "connector_account_id": _id_string(connector_account_id, nullable=True),
        "destination": None if destination is None else unicodedata.normalize("NFC", destination),
        "normalized_arguments": _normalize(normalized_arguments),
        "approval_nonce": unicodedata.normalize("NFC", idempotency_key),
    }
    canonical_json = json.dumps(
        binding,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
        allow_nan=False,
    )
    return hashlib.sha256(canonical_json.encode("utf-8")).hexdigest()
