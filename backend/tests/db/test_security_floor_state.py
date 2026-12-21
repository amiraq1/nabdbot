"""Security-floor singleton role separation and durable monotonic publication tests."""
from __future__ import annotations

import base64
import json
import os
import pytest
from datetime import datetime, timedelta, timezone
from pathlib import Path
import sys
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "backend"))
from app.core.security_floor import canonical_payload, create_envelope  # noqa: E402
from app.modules.store.postgres_store import PostgresConfigurationError, PostgresStore  # noqa: E402

psycopg = pytest.importorskip("psycopg")


def _dsn(name: str) -> str:
    value = os.environ.get(name, "").strip()
    if not value:
        if os.environ.get("NABDBOT_STRICT_DB_TESTS") == "1":
            pytest.fail(f"{name} is required when strict DB tests are enabled")
        pytest.skip(f"{name} is not configured")
    return value


def test_security_floor_state_role_grants_and_monotonicity() -> None:
    app_dsn = _dsn("NABDBOT_TEST_APP_DSN")
    admin_dsn = _dsn("NABDBOT_TEST_ADMIN_DSN")
    signer = Ed25519PrivateKey.generate()
    valid_until = datetime(2099, 1, 1, tzinfo=timezone.utc)
    published = []
    for minimum in (3, 4):
        # A new store models the admin connection used by each startup/restart.
        published.append(PostgresStore(admin_dsn).publish_security_floor(
            signer=signer, key_id="db-test", min_version_code=minimum,
            valid_until=valid_until,
        ))
    assert published[1]["seq"] == published[0]["seq"] + 1
    rotated = PostgresStore(admin_dsn).publish_security_floor(
        signer=signer, key_id="db-test-next", min_version_code=4,
        valid_until=valid_until + timedelta(hours=6),
    )
    assert rotated["seq"] == published[1]["seq"] + 1
    assert rotated["key_id"] == "db-test-next"
    restarted_state = PostgresStore(app_dsn).get_security_floor_state()
    assert restarted_state["seq"] == rotated["seq"]
    assert restarted_state["payload"] == rotated["payload"]
    assert restarted_state["payload"].encode("utf-8") == rotated["payload"].encode("utf-8")
    assert restarted_state["valid_until"] == rotated["valid_until"]
    assert json.loads(restarted_state["payload"]) == {
        "key_id": restarted_state["key_id"],
        "min_version_code": restarted_state["min_version_code"],
        "seq": restarted_state["seq"],
        "valid_until": restarted_state["valid_until"],
    }
    assert restarted_state["payload"] == canonical_payload(
        key_id=restarted_state["key_id"],
        min_version_code=restarted_state["min_version_code"],
        seq=restarted_state["seq"],
        valid_until=restarted_state["valid_until"],
    )
    assert PostgresStore(app_dsn).get_security_floor_state() == restarted_state
    for envelope in published:
        expected = create_envelope(
            signer=signer, key_id="db-test", min_version_code=envelope["min_version_code"],
            seq=envelope["seq"], valid_until=envelope["valid_until"],
        )
        assert envelope == expected
        signer.public_key().verify(
            base64.urlsafe_b64decode(envelope["signature"] + "=="),
            envelope["payload"].encode("utf-8"),
        )
    assert rotated == create_envelope(
        signer=signer, key_id="db-test-next", min_version_code=4,
        seq=rotated["seq"], valid_until=rotated["valid_until"],
    )
    signer.public_key().verify(
        base64.urlsafe_b64decode(rotated["signature"] + "=="), rotated["payload"].encode("utf-8")
    )
    with pytest.raises(PostgresConfigurationError, match="cannot decrease"):
        PostgresStore(admin_dsn).publish_security_floor(
            signer=signer, key_id="db-test-next", min_version_code=3,
            valid_until=valid_until + timedelta(hours=12),
        )
    with psycopg.connect(app_dsn) as conn:
        valid_until_type = conn.execute("""
            SELECT data_type FROM information_schema.columns
            WHERE table_schema = 'public' AND table_name = 'security_floor_state'
              AND column_name = 'valid_until'
        """).fetchone()
        assert valid_until_type == ("timestamp with time zone",)
        state = conn.execute("""
            SELECT seq, min_version_code, valid_until, key_id, payload, signature
            FROM public.security_floor_state WHERE singleton = TRUE
        """).fetchone()
        assert state is not None
        assert state[0] == rotated["seq"] and state[1] == 4
        assert state[3:] == ("db-test-next", rotated["payload"], rotated["signature"])
        assert state[2] == datetime.fromisoformat(rotated["valid_until"].replace("Z", "+00:00"))
        assert state[4].encode("utf-8") == rotated["payload"].encode("utf-8")
        parsed = json.loads(state[4])
        assert parsed == {"key_id": state[3], "min_version_code": state[1],
                          "seq": state[0], "valid_until": rotated["valid_until"]}
        with pytest.raises(psycopg.errors.InsufficientPrivilege):
            with conn.transaction():
                conn.execute("UPDATE public.security_floor_state SET seq = seq + 1 WHERE singleton = TRUE")
    with psycopg.connect(admin_dsn) as conn:
        with pytest.raises(psycopg.errors.CheckViolation):
            with conn.transaction():
                conn.execute("SET LOCAL ROLE nabdbot_admin")
                conn.execute("UPDATE public.security_floor_state SET seq = %s WHERE singleton = TRUE", (rotated["seq"] + 2,))
        with pytest.raises(psycopg.errors.CheckViolation):
            with conn.transaction():
                conn.execute("SET LOCAL ROLE nabdbot_admin")
                conn.execute("UPDATE public.security_floor_state SET seq = seq + 1, min_version_code = 3 WHERE singleton = TRUE")
