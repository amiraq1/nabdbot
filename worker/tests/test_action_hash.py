import re
import uuid

import pytest

from worker.action_hash import FORMAT_VERSION, compute_action_hash


BASE = {
    "user_id": uuid.UUID("aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"),
    "run_id": "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb",
    "step_id": None,
    "tool_name": "gmail_send",
    "tool_schema_version": 3,
    "connector_account_id": "cccccccc-cccc-4ccc-8ccc-cccccccccccc",
    "destination": "recipient@example.test",
    "normalized_arguments": {"subject": "Hello", "body": {"text": "world"}},
    "idempotency_key": "action-key-1",
}


def digest(**overrides):
    return compute_action_hash(**(BASE | overrides))


def test_nested_object_order_is_invariant():
    first = {"z": [{"b": 2, "a": 1}], "a": {"y": 4, "x": 3}}
    second = {"a": {"x": 3, "y": 4}, "z": [{"a": 1, "b": 2}]}
    assert digest(normalized_arguments=first) == digest(normalized_arguments=second)


def test_array_order_remains_significant():
    assert digest(normalized_arguments={"items": ["first", "second"]}) != digest(
        normalized_arguments={"items": ["second", "first"]}
    )


@pytest.mark.parametrize(
    "field,alternate",
    [
        ("user_id", "dddddddd-dddd-4ddd-8ddd-dddddddddddd"),
        ("run_id", "eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee"),
        ("step_id", "ffffffff-ffff-4fff-8fff-ffffffffffff"),
        ("tool_name", "calendar_commit"),
        ("tool_schema_version", 4),
        ("connector_account_id", "other-account"),
        ("destination", "other@example.test"),
        ("normalized_arguments", {"body": {"text": "changed"}, "subject": "Hello"}),
        ("idempotency_key", "action-key-2"),
    ],
)
def test_hash_binds_every_action_field(field, alternate):
    assert digest() != digest(**{field: alternate})


def test_optional_nullable_fields_are_bound():
    assert digest(connector_account_id=None) != digest()
    assert digest(destination=None) != digest()
    assert digest(step_id="11111111-1111-4111-8111-111111111111") != digest()


def test_unicode_strings_use_nfc():
    composed = "caf\u00e9"
    decomposed = "cafe\u0301"
    assert digest(destination=composed, normalized_arguments={"label": composed}) == digest(
        destination=decomposed, normalized_arguments={"label": decomposed}
    )


@pytest.mark.parametrize("value", [float("nan"), float("inf"), float("-inf")])
def test_non_finite_floats_are_rejected(value):
    with pytest.raises(ValueError, match="NaN and Infinity"):
        digest(normalized_arguments={"number": value})


@pytest.mark.parametrize("value", [object(), (1, 2), {1: "non-string key"}])
def test_unsupported_values_and_non_string_keys_are_rejected(value):
    expected = TypeError
    with pytest.raises(expected):
        digest(normalized_arguments=value)


def test_keys_colliding_after_nfc_are_rejected():
    with pytest.raises(ValueError, match="collide"):
        digest(normalized_arguments={"caf\u00e9": 1, "cafe\u0301": 2})


def test_output_is_lowercase_sha256_hex():
    result = digest()
    assert re.fullmatch(r"[0-9a-f]{64}", result)
    assert FORMAT_VERSION == "nabdbot-action-hash-v1"
