from __future__ import annotations

import asyncio
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
import socket
import threading
from typing import Any
import uuid

import psycopg
import pytest

from worker.action_hash import compute_action_hash
from worker.config import WorkerSettings
from worker.runtime import ApprovalExecutor, ToolRegistry, WorkerRuntime
from worker.store import PostgresWorkerStore
from worker.web_fetch import WebFetchHandler


def _dsn(name: str) -> str:
    value = os.environ.get(name, "").strip()
    if not value:
        if os.environ.get("NABDBOT_STRICT_DB_TESTS", "").strip() == "1":
            pytest.fail(f"{name} is required when NABDBOT_STRICT_DB_TESTS=1")
        pytest.skip(f"{name} is not set; skipping PostgreSQL web_fetch E2E")
    return value


def _set_tenant_context(cursor: psycopg.Cursor, user_id: Any) -> None:
    cursor.execute("SELECT set_config('app.current_user_id', %s, true)", (str(user_id),))


def test_approved_web_fetch_outbox_executes_with_safe_egress_and_audits_denial(
    seeded_gateway_tenants: dict[str, dict[str, Any]],
) -> None:
    from backend.app.egress import SafeEgressClient

    response_body = b"public page api_key=top-secret"
    requests: list[str] = []
    owner_dsn = _dsn("NABDBOT_TEST_OWNER_DSN")
    app_dsn = _dsn("NABDBOT_TEST_APP_DSN")

    class LocalHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def do_GET(self) -> None:
            requests.append(self.path)
            self.send_response(200)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("Content-Length", str(len(response_body)))
            self.end_headers()
            self.wfile.write(response_body)

        def log_message(self, *_: object) -> None:
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), LocalHandler)
    server.daemon_threads = True
    server_thread = threading.Thread(target=server.serve_forever, daemon=True)
    server_thread.start()
    records: list[dict[str, Any]] = []
    try:
        for label, url in (
            ("a", "http://public.example/ok"),
            ("b", "http://blocked.example/denied"),
        ):
            tenant = seeded_gateway_tenants[label]
            arguments = {"url": url, "method": "GET"}
            approval_id = uuid.uuid4()
            idempotency_key = f"web-fetch-e2e-{uuid.uuid4()}"
            action_hash = compute_action_hash(
                user_id=tenant["user_id"],
                run_id=tenant["run_id"],
                step_id=None,
                tool_name="web_fetch",
                tool_schema_version=1,
                connector_account_id=None,
                destination=None,
                normalized_arguments=arguments,
                idempotency_key=idempotency_key,
            )

            with psycopg.connect(owner_dsn) as conn, conn.transaction(), conn.cursor() as cur:
                _set_tenant_context(cur, tenant["user_id"])
                cur.execute(
                    """
                    INSERT INTO public.approvals (
                        id, run_id, user_id, tool_name, tool_schema_version,
                        connector_account_id, destination, action_hash, idempotency_key,
                        approved_payload_snapshot, status
                    ) VALUES (%s, %s, %s, 'web_fetch', 1, NULL, NULL, %s, %s, %s::jsonb, 'pending')
                    """,
                    (
                        approval_id,
                        tenant["run_id"],
                        tenant["user_id"],
                        action_hash,
                        idempotency_key,
                        json.dumps(arguments),
                    ),
                )

            with psycopg.connect(app_dsn) as conn, conn.transaction(), conn.cursor() as cur:
                _set_tenant_context(cur, tenant["user_id"])
                cur.execute(
                    "SELECT status, outcome FROM public.decide_approval(%s, 'approve', %s)",
                    (approval_id, action_hash),
                )
                assert cur.fetchone() == ("approved", "decided")

            with psycopg.connect(owner_dsn) as conn, conn.transaction(), conn.cursor() as cur:
                _set_tenant_context(cur, tenant["user_id"])
                cur.execute(
                    """
                    INSERT INTO public.outbox (user_id, run_id, topic, payload, available_at)
                    VALUES (%s, %s, 'approval.execution.requested', %s::jsonb, now() - interval '1 second')
                    RETURNING id
                    """,
                    (
                        tenant["user_id"],
                        tenant["run_id"],
                        json.dumps({"approval_id": str(approval_id)}),
                    ),
                )
                outbox_id = cur.fetchone()[0]
            records.append(
                {
                    "tenant": tenant,
                    "approval_id": str(approval_id),
                    "action_hash": action_hash,
                    "outbox_id": outbox_id,
                    "url": url,
                }
            )

        pinned_connections: list[tuple[str, int]] = []

        def resolver(host: str, _port: int) -> list[str]:
            return ["10.23.0.8"] if host == "blocked.example" else ["93.184.216.34"]

        def connector(ip: str, port: int, timeout: float) -> socket.socket:
            pinned_connections.append((ip, port))
            return socket.create_connection(("127.0.0.1", server.server_port), timeout=timeout)

        registry = ToolRegistry()
        registry.register(
            "web_fetch",
            1,
            WebFetchHandler(
                client_factory=lambda: SafeEgressClient(resolver=resolver, connector=connector)
            ),
        )
        settings = WorkerSettings(
            database_url=_dsn("NABDBOT_TEST_WORKER_DSN"),
            worker_id="web-fetch-e2e",
            app_env="test",
            batch_size=10,
        )
        store = PostgresWorkerStore(settings)
        runtime = WorkerRuntime(store, ApprovalExecutor(store, registry), batch_size=10)
        assert asyncio.run(runtime.run_once()) == 2
    finally:
        server.shutdown()
        server.server_close()
        server_thread.join(timeout=2)

    assert requests == ["/ok"]
    assert pinned_connections == [("93.184.216.34", 80)]

    for record in records:
        tenant = record["tenant"]
        user_id = tenant["user_id"]
        with psycopg.connect(owner_dsn) as conn, conn.transaction(), conn.cursor() as cur:
            _set_tenant_context(cur, user_id)
            cur.execute("SELECT status FROM public.approvals WHERE id = %s", (record["approval_id"],))
            assert cur.fetchone()[0] == "consumed"
            cur.execute(
                "SELECT status, error_code FROM public.agent_runs WHERE id = %s",
                (tenant["run_id"],),
            )
            run_status = cur.fetchone()
            cur.execute("SELECT status, attempts FROM public.outbox WHERE id = %s", (record["outbox_id"],))
            assert cur.fetchone() == ("delivered", 1)
            cur.execute(
                """
                SELECT phase, outcome, metadata FROM public.audit_log
                WHERE user_id = %s AND resource_id = %s AND action = 'approval.execute'
                ORDER BY sequence
                """,
                (user_id, record["approval_id"]),
            )
            audit_rows = cur.fetchall()

        expected_outcome = "success" if record["url"] == "http://public.example/ok" else "denied"
        assert [(row[0], row[1]) for row in audit_rows] == [
            ("intent", "pending"),
            ("outcome", expected_outcome),
        ]
        if expected_outcome == "success":
            assert run_status == ("completed", None)
            assert audit_rows[-1][2]["body_preview"] == "public page api_key=[REDACTED]"
            assert "top-secret" not in repr(audit_rows[-1][2])
        else:
            assert run_status == ("failed", "SSRF_BLOCKED_IP")
            assert audit_rows[-1][2]["error_code"] == "SSRF_BLOCKED_IP"
            assert audit_rows[-1][2]["classification"] == "permanent_policy_denial"
            assert "10.23.0.8" not in repr(audit_rows[-1][2])
