from __future__ import annotations

import argparse
from email.message import Message
import importlib.util
import io
import json
from pathlib import Path
import stat
from urllib.error import HTTPError

import pytest


SCRIPT = Path(__file__).parents[2] / "scripts" / "benchmark_free_llm.py"
SPEC = importlib.util.spec_from_file_location("benchmark_free_llm", SCRIPT)
assert SPEC is not None and SPEC.loader is not None
benchmark = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(benchmark)


def test_dry_run_marks_all_candidates_not_run(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in (
        "NOMASK_API_KEY",
        "NOMASK_BENCH_FREE_ONLY",
        "CF_ACCOUNT_ID",
        "CF_API_TOKEN",
        "CF_FREE_QUOTA_CONFIRMED",
        "NVIDIA_API_KEY",
        "NVIDIA_BASE_URL",
        "NVIDIA_FREE_ACCESS_CONFIRMED",
        "NVIDIA_PROGRAMMATIC_ACCESS_CONFIRMED",
    ):
        monkeypatch.delenv(name, raising=False)

    result = benchmark.run_benchmark(
        argparse.Namespace(
            run_requests=False,
            repetitions=3,
            delay=0,
            timeout=1,
            max_tokens=64,
        )
    )

    assert result["request_policy"]["paid_fallback"] is False
    assert result["summary"][0]["requests"] == 0
    assert {provider["status"] for provider in result["providers"]} == {"NOT_RUN_DRY_RUN"}
    assert all(not provider["requests"] for provider in result["providers"])


def test_free_quota_confirmation_is_required_before_network(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("NOMASK_API_KEY", "placeholder-not-a-real-key")
    monkeypatch.delenv("NOMASK_BENCH_FREE_ONLY", raising=False)
    spec = benchmark.provider_specs()[0]

    status, _reason = benchmark._status_for(spec, run_requests=True)

    assert status == "NOT_RUN_FREE_ACCESS_UNCONFIRMED"


def test_rating_csv_adds_only_human_scores(tmp_path: Path) -> None:
    results = {
        "providers": [
            {
                "provider": "nomask",
                "requests": [
                    {
                        "response_id": "nomask:ar-explain:1",
                        "success": True,
                        "latency_ms": 101.5,
                        "arabic_quality": None,
                    }
                ],
            }
        ]
    }
    results_path = tmp_path / "results.json"
    results_path.write_text(json.dumps(results), encoding="utf-8")
    ratings_path = tmp_path / "ratings.csv"
    ratings_path.write_text(
        "response_id,factuality,clarity,grammar,arabic_register,instruction_following,notes\n"
        "nomask:ar-explain:1,4,3,4,3,4,واضح\n",
        encoding="utf-8",
    )

    scored = benchmark.apply_ratings(results_path, ratings_path)

    assert scored["providers"][0]["requests"][0]["arabic_quality"]["mean_0_to_4"] == 3.6
    assert scored["summary"][0]["arabic_quality_mean_0_to_4"] == 3.6


def test_rating_csv_rejects_scores_outside_zero_to_four(tmp_path: Path) -> None:
    results_path = tmp_path / "results.json"
    results_path.write_text('{"providers": []}', encoding="utf-8")
    ratings_path = tmp_path / "ratings.csv"
    ratings_path.write_text(
        "response_id,factuality,clarity,grammar,arabic_register,instruction_following,notes\n"
        "unknown,5,3,3,3,3,bad\n",
        encoding="utf-8",
    )

    with pytest.raises(ValueError, match="0 to 4"):
        benchmark.apply_ratings(results_path, ratings_path)


def test_http_429_is_recorded_with_rate_limit_headers(monkeypatch: pytest.MonkeyPatch) -> None:
    headers = Message()
    headers["X-RateLimit-Remaining-Requests"] = "0"
    error = HTTPError("https://api.nomask.ai/v1/chat/completions", 429, "limited", headers, io.BytesIO())

    def fail_request(*_args: object, **_kwargs: object) -> None:
        raise error

    monkeypatch.setattr(benchmark, "urlopen", fail_request)
    spec = {
        "id": "nomask",
        "model": "solar-mini-4-5",
        "base_url": "https://api.nomask.ai/v1",
        "key": "test-only",
    }

    result = benchmark._send_one(spec, {"id": "ar-explain", "text": "اختبار اصطناعي"}, 1, 1, 32)

    assert result["http_status"] == 429
    assert result["success"] is False
    assert result["rate_limit_headers"] == {"x-ratelimit-remaining-requests": "0"}


def test_benchmark_output_permissions_are_private(tmp_path: Path) -> None:
    output = tmp_path / "benchmark.json"
    output.write_text("previous", encoding="utf-8")
    output.chmod(0o644)

    benchmark._write_json(output, {"measurement": "test"})

    assert stat.S_IMODE(output.stat().st_mode) == 0o600
