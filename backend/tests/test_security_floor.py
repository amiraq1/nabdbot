from __future__ import annotations

import asyncio
import base64
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path
import sys

import pytest
from fastapi.testclient import TestClient
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "backend"))
from app.core.security_floor import (  # noqa: E402
    InMemorySecurityFloorStore, canonical_payload, create_envelope, load_signer,
)
from app.core.config import Settings  # noqa: E402
from app.main import create_app  # noqa: E402
from app.main import _RequestContextMiddleware  # noqa: E402
from app.core.runtime_limits import RuntimeLimits  # noqa: E402
from app.core.timings import load_timings  # noqa: E402


def test_payload_canonical_utf8_and_signature_roundtrip(tmp_path: Path) -> None:
    key = Ed25519PrivateKey.generate()
    envelope = create_envelope(signer=key, key_id="fixture-key", min_version_code=7,
                               seq=4, valid_until="2027-01-01T00:00:00Z")
    assert envelope["payload"] == canonical_payload(key_id="fixture-key", min_version_code=7,
        seq=4, valid_until="2027-01-01T00:00:00Z")
    assert "\\u" not in envelope["payload"]
    sig = base64.urlsafe_b64decode(str(envelope["signature"]) + "==")
    key.public_key().verify(sig, str(envelope["payload"]).encode("utf-8"))
    assert json.loads(str(envelope["payload"]))["seq"] == envelope["seq"]


def test_floor_endpoint_and_shared_golden_vector() -> None:
    settings = Settings(app_env="test", timings_path=ROOT / "config/timings.json")
    with TestClient(create_app(settings=settings)) as client:
        result = client.get("/v1/security-floor")
        repeated = client.get("/v1/security-floor")
    assert result.status_code == 200
    assert set(result.json()) == {"seq", "min_version_code", "valid_until", "key_id", "payload", "signature"}
    assert repeated.json() == result.json()
    assert result.json()["payload"] == canonical_payload(
        key_id=result.json()["key_id"], min_version_code=result.json()["min_version_code"],
        seq=result.json()["seq"], valid_until=result.json()["valid_until"],
    )
    payload_fields = json.loads(result.json()["payload"])
    assert payload_fields == {
        "key_id": result.json()["key_id"],
        "min_version_code": result.json()["min_version_code"],
        "seq": result.json()["seq"],
        "valid_until": result.json()["valid_until"],
    }
    path = ROOT / "android/app/src/test/resources/security_floor_golden.json"
    floor = json.loads(path.read_text(encoding="utf-8"))
    public = base64.urlsafe_b64decode(str(floor["test_public_key"]) + "==")
    Ed25519PublicKey.from_public_bytes(public).verify(
        base64.urlsafe_b64decode(str(floor["signature"]) + "=="),
        str(floor["payload"]).encode("utf-8"),
    )


def test_memory_store_renews_with_exactly_next_sequence_and_never_lowers_minimum() -> None:
    store = InMemorySecurityFloorStore()
    signer = Ed25519PrivateKey.generate()
    valid_until = datetime(2027, 1, 1, tzinfo=timezone.utc)
    first = store.publish(signer=signer, key_id="memory-key", min_version_code=7,
                          valid_until=valid_until)
    assert store.get_security_floor_state() == first
    assert store.get_security_floor_state() == first

    renewed = store.publish(signer=signer, key_id="memory-key", min_version_code=7,
                            valid_until=valid_until + timedelta(hours=6))
    assert renewed["seq"] == first["seq"] + 1
    assert renewed["payload"] != first["payload"]
    assert store.get_security_floor_state() == renewed

    rotated = store.publish(signer=signer, key_id="memory-key-next", min_version_code=8,
                            valid_until=valid_until + timedelta(hours=12))
    assert rotated["seq"] == renewed["seq"] + 1
    assert rotated["key_id"] == "memory-key-next"
    with pytest.raises(ValueError, match="cannot decrease"):
        store.publish(signer=signer, key_id="memory-key-next", min_version_code=7,
                      valid_until=valid_until + timedelta(hours=18))


@pytest.mark.parametrize("key_id", [None, "test", "test-key", "test-vector", "fixture-key",
                                    "db-test", "ephemeral-config-test", "development-memory", "release"])
def test_production_signer_rejects_missing_or_test_key_id(key_id: str | None) -> None:
    if key_id == "release":
        with pytest.raises(ValueError):
            load_signer("bad", key_id, 1, production=True)
    else:
        with pytest.raises(ValueError):
            load_signer("bad", key_id, 1, production=True)


def test_production_signer_requires_positive_minimum() -> None:
    key = Ed25519PrivateKey.generate().private_bytes(serialization.Encoding.Raw,
        serialization.PrivateFormat.Raw, serialization.NoEncryption())
    encoded = base64.urlsafe_b64encode(key).decode().rstrip("=")
    for minimum in (None, 0, -1):
        with pytest.raises(ValueError):
            load_signer(encoded, "prod", minimum, production=True)


@pytest.mark.parametrize("header, expected", [
    (None, 426), ("oops", 400), ("0", 400), ("-1", 400), ("2147483648", 400),
    ("6", 426), ("7", 200), ("8", 200), ("2147483647", 200),
])
def test_production_version_gate(header: str | None, expected: int) -> None:
    settings = Settings(app_env="production", security_floor_min_version_code=7,
                        timings_path=ROOT / "config/timings.json")
    async def inner(scope, receive, send):
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b"ok"})
    middleware = _RequestContextMiddleware(inner, max_body_bytes=1000, settings=settings,
        runtime_limits=RuntimeLimits(load_timings(ROOT / "config/timings.json")),
        security_floor_store=object())
    headers = [] if header is None else [(b"x-app-version-code", header.encode())]
    scope = {"type": "http", "method": "GET", "path": "/v1/version-gated",
        "headers": headers, "client": ("127.0.0.1", 9), "scheme": "http", "query_string": b""}
    async def receive():
        return {"type": "http.request", "body": b"", "more_body": False}
    messages = []
    async def send(message):
        messages.append(message)
    asyncio.run(middleware(scope, receive, send))
    response_start = next(m for m in messages if m["type"] == "http.response.start")
    assert response_start["status"] == expected
    if expected == 426:
        body = json.loads(next(m["body"] for m in messages if m["type"] == "http.response.body"))
        assert "error" in body
        assert body["min_version_code"] == 7


@pytest.mark.parametrize("method,path", [("GET", "/health"), ("GET", "/healthz"),
    ("GET", "/readyz"), ("GET", "/v1/security-floor"), ("POST", "/v1/auth/logout")])
def test_production_version_gate_exemptions(method: str, path: str) -> None:
    settings = Settings(app_env="production", security_floor_min_version_code=7,
                        timings_path=ROOT / "config/timings.json")
    async def inner(scope, receive, send):
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b"ok"})
    middleware = _RequestContextMiddleware(inner, max_body_bytes=1000, settings=settings,
        runtime_limits=RuntimeLimits(load_timings(ROOT / "config/timings.json")),
        security_floor_store=object())
    scope = {"type": "http", "method": method, "path": path, "headers": [],
        "client": ("127.0.0.1", 9), "scheme": "http", "query_string": b""}
    async def receive(): return {"type": "http.request", "body": b"", "more_body": False}
    messages = []
    async def send(message): messages.append(message)
    asyncio.run(middleware(scope, receive, send))
    assert next(m["status"] for m in messages if m["type"] == "http.response.start") == 200


@pytest.mark.parametrize("path", ["/v1/internal/status", "/internal/status", "/worker/status"])
def test_internal_and_worker_routes_are_not_version_gated(path: str) -> None:
    settings = Settings(app_env="production", security_floor_min_version_code=7,
                        timings_path=ROOT / "config/timings.json")
    async def inner(scope, receive, send):
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b"ok"})
    middleware = _RequestContextMiddleware(inner, max_body_bytes=1000, settings=settings,
        runtime_limits=RuntimeLimits(load_timings(ROOT / "config/timings.json")),
        security_floor_store=object())
    scope = {"type": "http", "method": "GET", "path": path, "headers": [],
        "client": ("127.0.0.1", 9), "scheme": "http", "query_string": b""}
    async def receive(): return {"type": "http.request", "body": b"", "more_body": False}
    messages = []
    async def send(message): messages.append(message)
    asyncio.run(middleware(scope, receive, send))
    assert next(m["status"] for m in messages if m["type"] == "http.response.start") == 200
