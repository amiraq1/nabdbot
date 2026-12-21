"""Canonical Ed25519-signed security floor envelopes."""
from __future__ import annotations

import base64
import json
import re
from datetime import datetime, timezone
from threading import Lock
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

_TEST_KEY_IDS = frozenset({
    "test", "test-key", "test_key", "test-key-id", "test-vector", "fixture-key",
    "db-test", "ephemeral-config-test", "development-memory",
})


def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def canonical_payload(*, key_id: str, min_version_code: int, seq: int, valid_until: str) -> str:
    return json.dumps({"key_id": key_id, "min_version_code": min_version_code,
                       "seq": seq, "valid_until": valid_until},
                      ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def canonical_valid_until(value: datetime) -> str:
    if value.tzinfo is None or value.utcoffset() is None:
        raise ValueError("Security floor valid_until must be timezone-aware")
    return value.astimezone(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


class InMemorySecurityFloorStore:
    """Explicit process-local floor state for development and test modes."""

    def __init__(self) -> None:
        self._lock = Lock()
        self._seq = 0
        self._min_version_code = 0
        self._envelope: dict[str, Any] | None = None

    def publish(self, *, signer: Ed25519PrivateKey, key_id: str,
                min_version_code: int, valid_until: datetime) -> dict[str, Any]:
        if isinstance(min_version_code, bool) or not isinstance(min_version_code, int) or min_version_code <= 0:
            raise ValueError("Security floor minimum version must be a positive integer")
        valid_until_text = canonical_valid_until(valid_until)
        with self._lock:
            if self._envelope is not None and min_version_code < self._min_version_code:
                raise ValueError("Security floor minimum version cannot decrease")
            seq = self._seq + 1
            envelope = create_envelope(
                signer=signer, key_id=key_id, min_version_code=min_version_code,
                seq=seq, valid_until=valid_until_text,
            )
            self._seq = seq
            self._min_version_code = min_version_code
            self._envelope = envelope
            return dict(envelope)

    def get_security_floor_state(self) -> dict[str, Any]:
        with self._lock:
            if self._envelope is None:
                raise RuntimeError("Security floor state is unavailable")
            return dict(self._envelope)


def load_signer(private_key_b64: str | None, key_id: str | None, min_version_code: int | None,
                *, production: bool) -> Ed25519PrivateKey | None:
    if not production:
        return None
    if not private_key_b64 or not key_id or not re.fullmatch(r"[A-Za-z0-9._-]{1,64}", key_id):
        raise ValueError("Security floor signing configuration is missing or malformed")
    if key_id.casefold() in _TEST_KEY_IDS:
        raise ValueError("Test security floor key IDs are forbidden in production")
    if isinstance(min_version_code, bool) or not isinstance(min_version_code, int) or min_version_code <= 0:
        raise ValueError("Security floor minimum version must be a positive integer")
    try:
        if not re.fullmatch(r"[A-Za-z0-9_-]+", private_key_b64):
            raise ValueError
        raw = base64.b64decode(
            private_key_b64 + "=" * (-len(private_key_b64) % 4),
            altchars=b"-_",
            validate=True,
        )
        if len(raw) != 32:
            raise ValueError
        return Ed25519PrivateKey.from_private_bytes(raw)
    except Exception as exc:
        raise ValueError("Security floor private key is malformed") from exc


def create_envelope(*, signer: Ed25519PrivateKey, key_id: str, min_version_code: int,
                    seq: int, valid_until: str) -> dict[str, object]:
    payload = canonical_payload(key_id=key_id, min_version_code=min_version_code,
                                seq=seq, valid_until=valid_until)
    signature = b64url(signer.sign(payload.encode("utf-8")))
    return {"seq": seq, "min_version_code": min_version_code, "valid_until": valid_until,
            "key_id": key_id, "payload": payload, "signature": signature}
