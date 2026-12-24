from __future__ import annotations

import argparse
from email.message import Message
import importlib.util
import io
from pathlib import Path
import stat
from urllib.error import HTTPError

import pytest


SCRIPT = Path(__file__).parents[1] / "scripts" / "capacity_harness.py"
SPEC = importlib.util.spec_from_file_location("capacity_harness", SCRIPT)
assert SPEC is not None and SPEC.loader is not None
capacity_harness = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(capacity_harness)


def test_parse_concurrency_accepts_unique_bounded_levels() -> None:
    assert capacity_harness.parse_concurrency("1, 3,8") == [1, 3, 8]


@pytest.mark.parametrize("raw", ["", "0", "65", "1,1", "abc"])
def test_parse_concurrency_rejects_invalid_levels(raw: str) -> None:
    with pytest.raises(argparse.ArgumentTypeError):
        capacity_harness.parse_concurrency(raw)


def test_safe_target_drops_query_and_fragment() -> None:
    assert capacity_harness._safe_target("https://stage.example/v1/security-floor?token=secret#fragment") == (
        "https://stage.example/v1/security-floor"
    )


def test_safe_target_rejects_credentials_in_url() -> None:
    with pytest.raises(ValueError, match="Credentials in URL"):
        capacity_harness._safe_target("https://user:password@stage.example/healthz")


def test_level_summary_computes_success_and_latency_percentiles() -> None:
    results = [
        {"status": 200, "error": None, "latency_ms": 10.0},
        {"status": 204, "error": None, "latency_ms": 20.0},
        {"status": 503, "error": None, "latency_ms": 30.0},
        {"status": None, "error": "TimeoutError", "latency_ms": 40.0},
    ]
    summary = capacity_harness._level_summary(results, duration_s=2.0, concurrency=2)

    assert summary["requests"] == 4
    assert summary["successes_2xx"] == 2
    assert summary["success_rate_percent"] == 50.0
    assert summary["http_status_counts"] == {"200": 1, "204": 1, "503": 1}
    assert summary["transport_error_counts"] == {"TimeoutError": 1}
    assert summary["latency_ms"] == {"p50": 20.0, "p95": 40.0, "p99": 40.0, "max": 40.0}


def test_load_is_refused_inside_ci_before_network(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("GITHUB_ACTIONS", "true")
    args = argparse.Namespace(
        url="https://staging.example/v1/security-floor",
        confirm_load_test=True,
        environment="staging",
        host_label="test-host",
        requests_per_level=1,
        concurrency=[1],
        timeout=1.0,
        auth_env=None,
        work_dir=Path("."),
    )

    with pytest.raises(RuntimeError, match="Refusing load test in CI"):
        capacity_harness.run_load(args)


def test_one_request_records_http_error_status(monkeypatch: pytest.MonkeyPatch) -> None:
    error = HTTPError("https://stage.example/read", 503, "unavailable", Message(), io.BytesIO())

    def fail_request(*_args: object, **_kwargs: object) -> None:
        raise error

    monkeypatch.setattr(capacity_harness, "urlopen", fail_request)

    result = capacity_harness._one_request("https://stage.example/read", {}, timeout=1)

    assert result["status"] == 503
    assert result["error"] is None


def test_capacity_output_permissions_are_private(tmp_path: Path) -> None:
    output = tmp_path / "evidence.json"
    output.write_text("previous", encoding="utf-8")
    output.chmod(0o644)

    capacity_harness._write_json(output, {"evidence": "test"})

    assert stat.S_IMODE(output.stat().st_mode) == 0o600
