"""Smoke-check PostgreSQL TLS and the exact runtime role separation contract."""

from __future__ import annotations

import os
import sys
from urllib.parse import urlparse

import psycopg


CONTRACTS = (
    ("NABDBOT_DATABASE_URL", "nabdbot_app_login", "nabdbot_app"),
    (
        "NABDBOT_SECURITY_FLOOR_ADMIN_DATABASE_URL",
        "nabdbot_admin_login",
        "nabdbot_admin",
    ),
    (
        "NABDBOT_WORKER_DATABASE_URL",
        "nabdbot_worker_login",
        "nabdbot_worker",
    ),
)
ALLOWED_RUNTIME_ROLES = frozenset(contract[2] for contract in CONTRACTS)


def verify_connection(env_name: str, login: str, role: str) -> None:
    if role not in ALLOWED_RUNTIME_ROLES:
        raise ValueError(f"Unsupported runtime role: {role!r}")
    dsn = os.environ[env_name]
    parsed = urlparse(dsn)
    if parsed.username != login:
        raise AssertionError(f"{env_name} must authenticate as {login}, got {parsed.username!r}")
    if parsed.hostname != "postgres" or "sslmode=verify-full" not in parsed.query:
        raise AssertionError(f"{env_name} must use postgres DNS with sslmode=verify-full")
    with psycopg.connect(dsn, connect_timeout=5) as conn, conn.transaction():
        row = conn.execute(
            """
            SELECT session_user,
                   pg_catalog.pg_has_role(session_user, 'nabdbot_app', 'member'),
                   pg_catalog.pg_has_role(session_user, 'nabdbot_admin', 'member'),
                   pg_catalog.pg_has_role(session_user, 'nabdbot_worker', 'member'),
                   pg_catalog.pg_has_role(session_user, 'nabdbot_audit', 'member'),
                   pg_catalog.pg_has_role(session_user, 'nabdbot_owner', 'member'),
                   (SELECT ssl FROM pg_catalog.pg_stat_ssl WHERE pid = pg_backend_pid())
            """
        ).fetchone()
        if row[0] != login:
            raise AssertionError(f"{env_name} authenticated as unexpected login {row[0]!r}")
        memberships = {
            name
            for name, member in (
                ("nabdbot_app", row[1]),
                ("nabdbot_admin", row[2]),
                ("nabdbot_worker", row[3]),
                ("nabdbot_audit", row[4]),
                ("nabdbot_owner", row[5]),
            )
            if member
        }
        if memberships != {role}:
            raise AssertionError(
                f"{env_name} must belong only to {role}: {sorted(memberships)}"
            )
        if row[6] is not True:
            raise AssertionError(f"{env_name} did not negotiate PostgreSQL TLS")
        # set_config is transaction-local here, equivalent to SET LOCAL ROLE.
        conn.execute("SELECT set_config('role', %s, true)", (role,))
        active_role = conn.execute("SELECT current_user").fetchone()[0]
        if active_role != role:
            raise AssertionError(f"{env_name} failed to SET ROLE {role}")


def main() -> None:
    contracts = {contract[0]: contract for contract in CONTRACTS}
    selected = sys.argv[1:] or list(contracts)
    unknown = sorted(set(selected) - set(contracts))
    if unknown:
        raise SystemExit(f"Unknown DSN contract(s): {', '.join(unknown)}")
    for env_name in selected:
        contract = contracts[env_name]
        verify_connection(*contract)
        print(f"TLS and role contract passed: {contract[0]} -> {contract[2]}")


if __name__ == "__main__":
    main()
