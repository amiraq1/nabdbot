#!/usr/bin/env python3
"""Repeatable text/Arabic benchmark for the ADR-008 free-provider candidates.

No API request is made unless --run-requests is supplied and the operator has
set the provider-specific free-entitlement confirmation variable. The script
never retries or falls back to another provider and never records API keys.
"""

from __future__ import annotations

import argparse
import csv
from datetime import datetime, timezone
import json
import math
import os
from pathlib import Path
import statistics
import sys
import time
from uuid import uuid4
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import Request, urlopen

PROMPT_SET_VERSION = "2026-12-21-v1"
PROMPTS = (
    {
        "id": "ar-explain",
        "text": "اشرح الفرق بين الذاكرة المؤقتة والنسخ الاحتياطي في جملتين، واذكر أن الأولى سريعة ومؤقتة وأن الثاني يُستخدم للاستعادة.",
    },
    {
        "id": "ar-steps",
        "text": "اكتب ثلاث خطوات مرقمة بالعربية الفصحى لعمل شاي بالنعناع، واجعل كل خطوة قصيرة.",
    },
    {
        "id": "ar-summary",
        "text": "لخّص هذه المعلومة في جملة عربية واضحة: «الخادم يسجل الطلب، يتحقق من الصلاحية، ثم يحفظ النتيجة في قاعدة البيانات. إذا فشل التحقق فلا يحفظ شيئاً». لا تضف حقائق جديدة.",
    },
)
SYSTEM_PROMPT = "أجب بالعربية الفصحى. التزم تماماً بطلب المستخدم، واكتب جواباً موجزاً دون مقدمات أو لغة أخرى."
RATING_FIELDS = (
    "factuality",
    "clarity",
    "grammar",
    "arabic_register",
    "instruction_following",
)
RATE_LIMIT_HEADER_PREFIXES = ("x-ratelimit-", "ratelimit-")


def _truthy(name: str) -> bool:
    return os.environ.get(name, "").strip().lower() in {"1", "true", "yes", "on"}


def _safe_https_base(value: str, name: str) -> str:
    parsed = urlsplit(value)
    if parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password:
        raise ValueError(f"{name} must be an HTTPS URL without embedded credentials")
    return value.rstrip("/")


def provider_specs() -> list[dict[str, Any]]:
    cf_account = os.environ.get("CF_ACCOUNT_ID", "").strip()
    cf_base = (
        f"https://api.cloudflare.com/client/v4/accounts/{cf_account}/ai/v1"
        if cf_account
        else None
    )
    nvidia_base = os.environ.get("NVIDIA_BASE_URL", "").strip()
    return [
        {
            "id": "nomask",
            "model": os.environ.get("NOMASK_MODEL", "solar-mini-4-5"),
            "base_url": _safe_https_base(os.environ.get("NOMASK_BASE_URL", "https://api.nomask.ai/v1"), "NOMASK_BASE_URL"),
            "endpoint": "openai-chat-completions",
            "key": os.environ.get("NOMASK_API_KEY", ""),
            "credential_env": "NOMASK_API_KEY",
            "entitlement_confirmed": _truthy("NOMASK_BENCH_FREE_ONLY"),
            "entitlement_env": "NOMASK_BENCH_FREE_ONLY",
            "ready_note": "Confirm in the provider account that this key is restricted to the free test allowance and a monthly spend cap is set.",
        },
        {
            "id": "cloudflare",
            "model": os.environ.get("CF_MODEL", "@cf/openai/gpt-oss-120b"),
            "base_url": cf_base,
            "endpoint": "openai-chat-completions",
            "key": os.environ.get("CF_API_TOKEN", ""),
            "credential_env": "CF_API_TOKEN",
            "entitlement_confirmed": _truthy("CF_FREE_QUOTA_CONFIRMED"),
            "entitlement_env": "CF_FREE_QUOTA_CONFIRMED",
            "ready_note": "Confirm in Cloudflare that sufficient free Neurons remain and no paid overage is enabled for this test.",
            "account_env": "CF_ACCOUNT_ID",
            "account_id": cf_account,
        },
        {
            "id": "nvidia",
            "model": os.environ.get("NVIDIA_MODEL", "moonshotai/kimi-k3.1-pro"),
            "base_url": _safe_https_base(nvidia_base, "NVIDIA_BASE_URL") if nvidia_base else None,
            "endpoint": "openai-chat-completions",
            "key": os.environ.get("NVIDIA_API_KEY", ""),
            "credential_env": "NVIDIA_API_KEY",
            "entitlement_confirmed": _truthy("NVIDIA_FREE_ACCESS_CONFIRMED") and _truthy("NVIDIA_PROGRAMMATIC_ACCESS_CONFIRMED"),
            "entitlement_env": "NVIDIA_FREE_ACCESS_CONFIRMED + NVIDIA_PROGRAMMATIC_ACCESS_CONFIRMED",
            "ready_note": "The reviewed exact-model reference says preview/playground only, not programmatic access; configure only after confirming an official programmatic endpoint and a free entitlement.",
        },
    ]


def _chat_endpoint(spec: dict[str, Any]) -> str:
    base = spec.get("base_url")
    if not base:
        raise ValueError("provider base URL/account ID is missing")
    return f"{base.rstrip('/')}/chat/completions"


def _request_body(model: str, prompt: str, max_tokens: int) -> dict[str, Any]:
    return {
        "model": model,
        "messages": [
            {"role": "system", "content": SYSTEM_PROMPT},
            {"role": "user", "content": prompt},
        ],
        "temperature": 0,
        "max_tokens": max_tokens,
        "stream": False,
    }


def _rate_limit_headers(headers: Any) -> dict[str, str]:
    if headers is None:
        return {}
    return {
        key.lower(): value
        for key, value in headers.items()
        if key.lower().startswith(RATE_LIMIT_HEADER_PREFIXES)
    }


def _send_one(spec: dict[str, Any], prompt: dict[str, str], repetition: int, timeout: float, max_tokens: int) -> dict[str, Any]:
    response_id = f"{spec['id']}:{prompt['id']}:{repetition}"
    started = time.perf_counter()
    try:
        endpoint = _chat_endpoint(spec)
        request = Request(
            endpoint,
            data=json.dumps(_request_body(spec["model"], prompt["text"], max_tokens), ensure_ascii=False).encode("utf-8"),
            headers={
                "Authorization": f"Bearer {spec['key']}",
                "Content-Type": "application/json",
                "User-Agent": "nabdbot-adr008-benchmark/1.0",
            },
            method="POST",
        )
        with urlopen(request, timeout=timeout) as response:
            status = response.status
            rate_headers = _rate_limit_headers(response.headers)
            payload = json.loads(response.read().decode("utf-8"))
        choices = payload.get("choices") or []
        message = choices[0].get("message", {}) if choices else {}
        output = message.get("content")
        if isinstance(output, list):
            output = "".join(part.get("text", "") for part in output if isinstance(part, dict))
        success = 200 <= status < 300 and isinstance(output, str) and bool(output.strip())
        usage = payload.get("usage") if isinstance(payload.get("usage"), dict) else None
        return {
            "response_id": response_id,
            "provider": spec["id"],
            "model": spec["model"],
            "prompt_id": prompt["id"],
            "repetition": repetition,
            "http_status": status,
            "success": success,
            "latency_ms": round((time.perf_counter() - started) * 1000, 2),
            "token_usage_reported_by_provider": usage,
            "rate_limit_headers": rate_headers,
            "output_arabic": output if isinstance(output, str) else None,
            "error_type": None if success else "InvalidOrEmptyCompletion",
            "arabic_quality": None,
        }
    except HTTPError as exc:
        status = exc.code
        rate_headers = _rate_limit_headers(exc.headers)
        exc.close()
        error_type = f"HTTP{status}"
    except (URLError, TimeoutError, OSError, ValueError, KeyError, IndexError, TypeError, json.JSONDecodeError) as exc:
        status = None
        rate_headers = {}
        error_type = type(exc).__name__
    return {
        "response_id": response_id,
        "provider": spec["id"],
        "model": spec["model"],
        "prompt_id": prompt["id"],
        "repetition": repetition,
        "http_status": status,
        "success": False,
        "latency_ms": round((time.perf_counter() - started) * 1000, 2),
        "token_usage_reported_by_provider": None,
        "rate_limit_headers": rate_headers,
        "output_arabic": None,
        "error_type": error_type,
        "arabic_quality": None,
    }


def _status_for(spec: dict[str, Any], run_requests: bool) -> tuple[str, str]:
    if not run_requests:
        return "NOT_RUN_DRY_RUN", "Pass --run-requests to make external requests."
    if not spec.get("base_url"):
        return "NOT_RUN_MISSING_ENDPOINT_CONFIGURATION", spec.get("ready_note", "Endpoint configuration is missing.")
    if not spec.get("key"):
        return "NOT_RUN_MISSING_CREDENTIAL", f"Set {spec['credential_env']} in the process environment."
    if not spec.get("entitlement_confirmed"):
        return "NOT_RUN_FREE_ACCESS_UNCONFIRMED", f"Set {spec['entitlement_env']} only after verifying the stated free-only condition. {spec.get('ready_note', '')}"
    return "READY", ""


def _provider_summary(provider: str, results: list[dict[str, Any]]) -> dict[str, Any]:
    successful = [item for item in results if item["success"]]
    latencies = [float(item["latency_ms"]) for item in results if item["latency_ms"] is not None]
    scores = [float(item["arabic_quality"]["mean_0_to_4"]) for item in successful if item.get("arabic_quality")]
    return {
        "provider": provider,
        "requests": len(results),
        "successes": len(successful),
        "success_rate_percent": round(100 * len(successful) / len(results), 2) if results else None,
        "latency_ms_p50": _percentile(latencies, 0.50),
        "latency_ms_p95": _percentile(latencies, 0.95),
        "latency_ms_p99": _percentile(latencies, 0.99),
        "arabic_quality_mean_0_to_4": round(statistics.fmean(scores), 3) if scores else None,
        "rated_responses": len(scores),
    }


def _percentile(values: list[float], percentile: float) -> float | None:
    if not values:
        return None
    ordered = sorted(values)
    return round(ordered[max(0, math.ceil(percentile * len(ordered)) - 1)], 2)


def run_benchmark(args: argparse.Namespace) -> dict[str, Any]:
    if args.repetitions < 1 or args.repetitions > 10:
        raise ValueError("--repetitions must be between 1 and 10")
    if args.delay < 0 or args.delay > 60:
        raise ValueError("--delay must be between 0 and 60 seconds")
    if args.max_tokens < 16 or args.max_tokens > 512:
        raise ValueError("--max-tokens must be between 16 and 512")
    specs = provider_specs()
    provider_runs: list[dict[str, Any]] = []
    all_results: list[dict[str, Any]] = []
    for spec in specs:
        status, reason = _status_for(spec, args.run_requests)
        spec_result: dict[str, Any] = {
            "provider": spec["id"],
            "model": spec["model"],
            "status": status,
            "skip_reason": reason or None,
            "requests": [],
        }
        if status == "READY":
            for repetition in range(1, args.repetitions + 1):
                for prompt in PROMPTS:
                    result = _send_one(spec, prompt, repetition, args.timeout, args.max_tokens)
                    spec_result["requests"].append(result)
                    all_results.append(result)
                    if args.delay:
                        time.sleep(args.delay)
            spec_result["status"] = "MEASURED"
        provider_runs.append(spec_result)
    return {
        "schema_version": 1,
        "benchmark": "Nabdbot ADR-008 free-provider text+Arabic benchmark",
        "prompt_set_version": PROMPT_SET_VERSION,
        "run_id": uuid4().hex,
        "captured_at_utc": datetime.now(timezone.utc).isoformat(),
        "measurement_scope": "Only actual HTTP responses in requests[] are measurements; NOT_RUN providers have no measured results.",
        "request_policy": {
            "synthetic_arabic_prompts_only": True,
            "automatic_retries": False,
            "automatic_provider_fallback": False,
            "paid_fallback": False,
            "max_output_tokens_per_call": args.max_tokens,
            "repetitions_per_prompt_per_provider": args.repetitions,
            "delay_between_requests_seconds": args.delay,
        },
        "providers": provider_runs,
        "summary": [_provider_summary(spec["id"], [r for r in all_results if r["provider"] == spec["id"]]) for spec in specs],
        "manual_rating_scale": "0-4 per rubric dimension; no score is generated automatically.",
    }


def _write_json(path: Path, payload: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    data = (json.dumps(payload, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    os.fchmod(descriptor, 0o600)
    with os.fdopen(descriptor, "wb") as stream:
        stream.write(data)


def apply_ratings(results_path: Path, ratings_path: Path) -> dict[str, Any]:
    payload = json.loads(results_path.read_text(encoding="utf-8"))
    by_id: dict[str, dict[str, int | str]] = {}
    with ratings_path.open(encoding="utf-8-sig", newline="") as stream:
        reader = csv.DictReader(stream)
        expected = {"response_id", *RATING_FIELDS, "notes"}
        if set(reader.fieldnames or []) != expected:
            raise ValueError("Ratings CSV headers must be: response_id," + ",".join(RATING_FIELDS) + ",notes")
        for row in reader:
            response_id = row["response_id"].strip()
            if not response_id or response_id in by_id:
                raise ValueError("Every rating needs a unique non-empty response_id")
            values: dict[str, int | str] = {}
            for field in RATING_FIELDS:
                try:
                    score = int(row[field])
                except (TypeError, ValueError) as exc:
                    raise ValueError(f"{field} must be an integer from 0 to 4") from exc
                if not 0 <= score <= 4:
                    raise ValueError(f"{field} must be an integer from 0 to 4")
                values[field] = score
            values["notes"] = row.get("notes", "")
            by_id[response_id] = values
    known_ids: set[str] = set()
    for provider in payload.get("providers", []):
        for result in provider.get("requests", []):
            response_id = result.get("response_id")
            known_ids.add(response_id)
            if response_id in by_id:
                values = by_id[response_id]
                scores = [int(values[field]) for field in RATING_FIELDS]
                result["arabic_quality"] = {
                    **values,
                    "mean_0_to_4": round(statistics.fmean(scores), 3),
                }
    unknown = sorted(set(by_id) - known_ids)
    if unknown:
        raise ValueError("Ratings reference unknown response_id(s): " + ", ".join(unknown))
    payload["summary"] = [
        _provider_summary(provider["provider"], provider.get("requests", []))
        for provider in payload.get("providers", [])
    ]
    return payload


def _save_command(args: argparse.Namespace) -> int:
    payload = run_benchmark(args)
    _write_json(args.output, payload)
    print(f"Saved benchmark record to {args.output}")
    print("Only providers marked MEASURED contain API observations; NOT_RUN is not a benchmark result.")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run-requests", action="store_true", help="Make external API calls; without it, records only skipped/not-run provider states")
    parser.add_argument("--repetitions", type=int, default=3, help="Sequential repetitions per Arabic prompt (1-10)")
    parser.add_argument("--delay", type=float, default=1.0, help="Seconds between provider requests to avoid burst testing")
    parser.add_argument("--timeout", type=float, default=45.0)
    parser.add_argument("--max-tokens", type=int, default=128)
    parser.add_argument("--output", type=Path, default=Path("adr008-benchmark.json"))
    parser.add_argument("--score-results", type=Path, help="Existing benchmark JSON to score using human ratings CSV")
    parser.add_argument("--ratings-csv", type=Path, help="CSV with response_id and five 0-4 ratings")
    parser.add_argument("--scored-output", type=Path, default=Path("adr008-benchmark-scored.json"))
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        if args.score_results:
            if not args.ratings_csv:
                parser.error("--score-results requires --ratings-csv")
            payload = apply_ratings(args.score_results, args.ratings_csv)
            _write_json(args.scored_output, payload)
            print(f"Saved human Arabic quality ratings to {args.scored_output}")
            return 0
        return _save_command(args)
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(f"benchmark_free_llm: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
