#!/usr/bin/env python3
"""Production-host capacity probe for Nabdbot.

This tool performs read-only HTTP GETs only. It refuses execution in CI and
requires an explicit load-test acknowledgement. Results from local/dev/CI
systems are not production capacity evidence.
"""

from __future__ import annotations

import argparse
from collections import Counter
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
import json
import math
import os
from pathlib import Path
import platform
import shutil
import socket
import statistics
import subprocess
import sys
import threading
import time
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit, urlunsplit
from urllib.request import Request, urlopen


def _read_int(path: Path) -> int | None:
    try:
        raw = path.read_text(encoding="ascii").strip()
    except (OSError, UnicodeError):
        return None
    if raw == "max":
        return None
    try:
        return int(raw)
    except ValueError:
        return None


def _meminfo_bytes() -> dict[str, int]:
    values: dict[str, int] = {}
    try:
        lines = Path("/proc/meminfo").read_text(encoding="ascii").splitlines()
    except OSError:
        return values
    for line in lines:
        parts = line.split()
        if len(parts) >= 2 and parts[1].isdigit():
            values[parts[0].rstrip(":")] = int(parts[1]) * 1024
    return values


def _memory_limit_bytes() -> int | None:
    candidates = (
        Path("/sys/fs/cgroup/memory.max"),
        Path("/sys/fs/cgroup/memory/memory.limit_in_bytes"),
    )
    for path in candidates:
        value = _read_int(path)
        if value and value < (1 << 60):
            return value
    return None


def _cpu_quota_cores() -> float | None:
    quota = _read_int(Path("/sys/fs/cgroup/cpu.max"))
    if quota is not None:
        try:
            period = int(Path("/sys/fs/cgroup/cpu.max").read_text(encoding="ascii").split()[1])
        except (OSError, IndexError, ValueError):
            return None
        return None if quota <= 0 else quota / period
    quota = _read_int(Path("/sys/fs/cgroup/cpu/cpu.cfs_quota_us"))
    period = _read_int(Path("/sys/fs/cgroup/cpu/cpu.cfs_period_us"))
    if quota is None or period is None or quota <= 0 or period <= 0:
        return None
    return quota / period


def _cpu_ticks() -> tuple[int, int] | None:
    try:
        fields = Path("/proc/stat").read_text(encoding="ascii").splitlines()[0].split()[1:]
        ticks = [int(value) for value in fields]
    except (OSError, IndexError, ValueError):
        return None
    if len(ticks) < 4:
        return None
    idle = ticks[3] + (ticks[4] if len(ticks) > 4 else 0)
    return sum(ticks), idle


def _net_counters() -> dict[str, dict[str, int]]:
    result: dict[str, dict[str, int]] = {}
    root = Path("/sys/class/net")
    try:
        interfaces = list(root.iterdir())
    except OSError:
        return result
    for interface in interfaces:
        if interface.name == "lo":
            continue
        received = _read_int(interface / "statistics/rx_bytes")
        sent = _read_int(interface / "statistics/tx_bytes")
        if received is not None and sent is not None:
            result[interface.name] = {"rx_bytes": received, "tx_bytes": sent}
    return result


def host_inventory(work_dir: Path) -> dict[str, Any]:
    memory = _meminfo_bytes()
    try:
        disk = shutil.disk_usage(work_dir)
        disk_info: dict[str, int] | None = {
            "total_bytes": disk.total,
            "used_bytes": disk.used,
            "free_bytes": disk.free,
        }
    except OSError:
        disk_info = None
    return {
        "hostname": socket.gethostname(),
        "os": platform.platform(),
        "kernel": platform.release(),
        "architecture": platform.machine(),
        "logical_cpu_count": os.cpu_count(),
        "cgroup_cpu_quota_cores": _cpu_quota_cores(),
        "host_memory_total_bytes": memory.get("MemTotal"),
        "host_memory_available_bytes": memory.get("MemAvailable"),
        "cgroup_memory_limit_bytes": _memory_limit_bytes(),
        "disk_for_work_dir": str(work_dir.resolve()),
        "disk": disk_info,
        "network_counters_before": _net_counters(),
    }


def _memory_used_percent() -> float | None:
    values = _meminfo_bytes()
    total = values.get("MemTotal")
    available = values.get("MemAvailable")
    if not total or available is None:
        return None
    return 100.0 * (total - available) / total


def _safe_target(url: str) -> str:
    parsed = urlsplit(url)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        raise ValueError("--url must be an absolute http(s) URL")
    if parsed.username is not None or parsed.password is not None:
        raise ValueError("Credentials in URL are forbidden; use --auth-env")
    # Keep path for reproducibility but omit query/fragment to avoid leaking data.
    return urlunsplit((parsed.scheme, parsed.netloc, parsed.path, "", ""))


def _one_request(url: str, headers: dict[str, str], timeout: float) -> dict[str, Any]:
    started = time.perf_counter()
    status: int | None = None
    error: str | None = None
    try:
        request = Request(url, headers=headers, method="GET")
        with urlopen(request, timeout=timeout) as response:
            status = response.status
            response.read(1024)
    except HTTPError as exc:
        status = exc.code
        exc.close()
    except (URLError, TimeoutError, OSError, ValueError) as exc:
        error = type(exc).__name__
    elapsed_ms = (time.perf_counter() - started) * 1000
    return {"status": status, "error": error, "latency_ms": elapsed_ms}


def _percentile(values: list[float], percentile: float) -> float | None:
    if not values:
        return None
    ordered = sorted(values)
    index = max(0, math.ceil(percentile * len(ordered)) - 1)
    return round(ordered[index], 2)


def _level_summary(results: list[dict[str, Any]], duration_s: float, concurrency: int) -> dict[str, Any]:
    latencies = [item["latency_ms"] for item in results]
    statuses = Counter(str(item["status"]) for item in results if item["status"] is not None)
    errors = Counter(item["error"] for item in results if item["error"] is not None)
    successes = sum(1 for item in results if item["status"] is not None and 200 <= item["status"] < 300)
    count = len(results)
    return {
        "concurrency": concurrency,
        "requests": count,
        "duration_seconds": round(duration_s, 3),
        "requests_per_second": round(count / duration_s, 3) if duration_s else None,
        "successes_2xx": successes,
        "success_rate_percent": round(100 * successes / count, 2) if count else None,
        "http_status_counts": dict(sorted(statuses.items())),
        "transport_error_counts": dict(sorted(errors.items())),
        "latency_ms": {
            "p50": _percentile(latencies, 0.50),
            "p95": _percentile(latencies, 0.95),
            "p99": _percentile(latencies, 0.99),
            "max": round(max(latencies), 2) if latencies else None,
        },
    }


class ResourceSampler:
    def __init__(self, interval_seconds: float = 0.5) -> None:
        self.interval_seconds = interval_seconds
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._samples: list[dict[str, float | None]] = []

    def _sample(self) -> None:
        previous = _cpu_ticks()
        while not self._stop.wait(self.interval_seconds):
            current = _cpu_ticks()
            cpu_percent: float | None = None
            if previous and current:
                total_delta = current[0] - previous[0]
                idle_delta = current[1] - previous[1]
                if total_delta > 0:
                    cpu_percent = max(0.0, 100.0 * (total_delta - idle_delta) / total_delta)
            self._samples.append({"host_cpu_busy_percent": cpu_percent, "host_memory_used_percent": _memory_used_percent()})
            previous = current

    def __enter__(self) -> ResourceSampler:
        self._thread = threading.Thread(target=self._sample, name="capacity-resource-sampler", daemon=True)
        self._thread.start()
        return self

    def __exit__(self, *_exc: object) -> None:
        self._stop.set()
        if self._thread:
            self._thread.join(timeout=2)

    def summary(self) -> dict[str, Any]:
        cpu = [float(item["host_cpu_busy_percent"]) for item in self._samples if item["host_cpu_busy_percent"] is not None]
        memory = [float(item["host_memory_used_percent"]) for item in self._samples if item["host_memory_used_percent"] is not None]
        return {
            "sample_interval_seconds": self.interval_seconds,
            "sample_count": len(self._samples),
            "host_cpu_busy_percent_avg": round(statistics.fmean(cpu), 2) if cpu else None,
            "host_cpu_busy_percent_max": round(max(cpu), 2) if cpu else None,
            "host_memory_used_percent_avg": round(statistics.fmean(memory), 2) if memory else None,
            "host_memory_used_percent_max": round(max(memory), 2) if memory else None,
            "note": "Host-wide samples include unrelated activity and are not process/container-attributed.",
        }


def parse_concurrency(raw: str) -> list[int]:
    try:
        values = [int(item.strip()) for item in raw.split(",") if item.strip()]
    except ValueError as exc:
        raise argparse.ArgumentTypeError("concurrency levels must be comma-separated integers") from exc
    if not values or any(value < 1 or value > 64 for value in values):
        raise argparse.ArgumentTypeError("concurrency levels must be between 1 and 64")
    if len(set(values)) != len(values):
        raise argparse.ArgumentTypeError("concurrency levels must be unique")
    return values


def _ci_detected() -> bool:
    return os.environ.get("GITHUB_ACTIONS", "").lower() == "true" or os.environ.get("CI", "").lower() == "true"


def _iperf3_probe(server: str | None, confirmed: bool) -> dict[str, Any] | None:
    if server is None:
        return None
    if not confirmed:
        raise RuntimeError("Pass --confirm-network-test only for an operator-approved iperf3 server.")
    if not server.strip() or server.startswith("-"):
        raise RuntimeError("--iperf3-server must be a host name or IP address, without command options.")
    executable = shutil.which("iperf3")
    if executable is None:
        raise RuntimeError("iperf3 is required when --iperf3-server is provided.")
    results: dict[str, Any] = {"server": server, "duration_seconds": 5, "parallel_streams": 1}
    for direction, extra in (("upload", []), ("download", ["--reverse"])):
        command = [executable, "--json", "--client", server, "--time", "5", "--parallel", "1", *extra]
        try:
            completed = subprocess.run(command, check=True, capture_output=True, text=True, timeout=20)
            report = json.loads(completed.stdout)
            interval = report["end"]["sum_received" if direction == "download" else "sum_sent"]
            results[direction] = {
                "bits_per_second": interval.get("bits_per_second"),
                "bytes": interval.get("bytes"),
                "seconds": interval.get("seconds"),
            }
        except (subprocess.CalledProcessError, subprocess.TimeoutExpired, json.JSONDecodeError, KeyError, TypeError) as exc:
            results[direction] = {"error": type(exc).__name__}
    return results


def run_load(args: argparse.Namespace) -> dict[str, Any]:
    if _ci_detected():
        raise RuntimeError("Refusing load test in CI; CI measurements cannot close ADR-007.")
    if not args.confirm_load_test:
        raise RuntimeError("Pass --confirm-load-test only after confirming the staging/production target and test window.")
    if args.environment not in {"staging", "production"}:
        raise RuntimeError("Capacity evidence runs require --environment staging or production; dev/local runs are not closure evidence.")
    if not args.host_label.strip():
        raise RuntimeError("--host-label is required for traceable host evidence.")
    if args.requests_per_level < 1 or args.requests_per_level > 5000:
        raise RuntimeError("--requests-per-level must be between 1 and 5000.")
    if args.requests_per_level * len(args.concurrency) > 10000:
        raise RuntimeError("Total requests exceed the 10,000-request safety cap.")
    target_label = _safe_target(args.url)
    iperf3_result = _iperf3_probe(args.iperf3_server, args.confirm_network_test)
    headers = {"User-Agent": "nabdbot-capacity-harness/1.0"}
    if args.auth_env:
        token = os.environ.get(args.auth_env)
        if token:
            headers["Authorization"] = token if token.startswith("Bearer ") else f"Bearer {token}"

    inventory = host_inventory(args.work_dir)
    levels: list[dict[str, Any]] = []
    with ResourceSampler() as sampler:
        for concurrency in args.concurrency:
            results: list[dict[str, Any]] = []
            started = time.perf_counter()
            with ThreadPoolExecutor(max_workers=concurrency) as pool:
                futures = [pool.submit(_one_request, args.url, headers, args.timeout) for _ in range(args.requests_per_level)]
                for future in as_completed(futures):
                    results.append(future.result())
            elapsed = time.perf_counter() - started
            levels.append(_level_summary(results, elapsed, concurrency))
    inventory["network_counters_after"] = _net_counters()
    before = inventory.get("network_counters_before", {})
    after = inventory["network_counters_after"]
    inventory["network_counter_delta_bytes"] = {
        name: {
            "rx_bytes": max(0, after.get(name, {}).get("rx_bytes", 0) - counters.get("rx_bytes", 0)),
            "tx_bytes": max(0, after.get(name, {}).get("tx_bytes", 0) - counters.get("tx_bytes", 0)),
        }
        for name, counters in before.items()
    }
    return {
        "schema_version": 1,
        "evidence_label": "OBSERVED_ON_DECLARED_HOST; environment identity must be independently verified",
        "captured_at_utc": datetime.now(timezone.utc).isoformat(),
        "environment": args.environment,
        "host_label": args.host_label,
        "host": inventory,
        "target": target_label,
        "target_method": "GET",
        "concurrency_levels": levels,
        "iperf3_network_probe": iperf3_result,
        "host_resource_samples": sampler.summary(),
        "measurement_notes": [
            "Read-only GET requests; no retries; only 2xx counts as success.",
            "Host-wide CPU, memory, and NIC counters can include unrelated activity.",
            "A declared environment label is not identity proof; attach provider/instance evidence separately.",
            "GitHub Actions and theoretical estimates are not accepted as production capacity evidence.",
        ],
    }


def _write_json(path: Path, value: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = (json.dumps(value, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    os.fchmod(descriptor, 0o600)
    with os.fdopen(descriptor, "wb") as handle:
        handle.write(payload)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--url", help="Read-only GET endpoint, e.g. https://staging.example/v1/security-floor")
    parser.add_argument("--environment", choices=("staging", "production", "dev"), default="dev")
    parser.add_argument("--host-label", default="", help="Operator-assigned host/instance label; never include credentials")
    parser.add_argument("--work-dir", type=Path, default=Path("."), help="Filesystem path whose disk capacity is recorded")
    parser.add_argument("--concurrency", type=parse_concurrency, default=parse_concurrency("1,5,10"))
    parser.add_argument("--requests-per-level", type=int, default=50)
    parser.add_argument("--timeout", type=float, default=10.0)
    parser.add_argument("--auth-env", help="Name of env var holding Authorization token (value is never printed or saved)")
    parser.add_argument("--iperf3-server", help="Optional operator-approved iperf3 server for upload/download throughput")
    parser.add_argument("--output", type=Path, default=Path("capacity-evidence.json"))
    parser.add_argument("--confirm-load-test", action="store_true", help="Explicitly acknowledge a controlled, read-only test window")
    parser.add_argument("--confirm-network-test", action="store_true", help="Acknowledge the separately approved 10-second iperf3 transfer")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.url is None:
        parser.error("--url is required; this tool intentionally does not make production measurements by default")
    try:
        result = run_load(args)
    except (RuntimeError, ValueError) as exc:
        print(f"capacity_harness: {exc}", file=sys.stderr)
        return 2
    _write_json(args.output, result)
    print(f"Wrote {args.environment} capacity observations for {result['target']} to {args.output}")
    print("These observations do not close ADR-007 until the host identity and all acceptance evidence are reviewed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
