#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../../.." && pwd)"
MIGRATIONS_DIR="${REPO_ROOT}/backend/db/migrations"
TEST_DIR="${REPO_ROOT}/backend/tests/db"
TEST_FILES=(
    "${TEST_DIR}/test_rls_isolation.py"
    "${TEST_DIR}/test_auth_sessions.py"
    "${TEST_DIR}/test_approvals_gateway.py"
    "${TEST_DIR}/test_audit_recovery.py"
    "${TEST_DIR}/test_approval_state_machine.py"
)

PG_IMAGE="${NABDBOT_PG_IMAGE:-postgres:16-alpine}"
PG_DB="nabdbot_test"
PG_SUPERUSER="nabdbot_bootstrap"
CONTAINER_NAME="nabdbot-pg-rls-test-$$"
CONTAINER_STARTED=0
STRICT_MODE="${NABDBOT_STRICT_DB_TESTS:-0}"

cleanup() {
    if [[ "${CONTAINER_STARTED}" -eq 1 ]]; then
        docker rm -f "${CONTAINER_NAME}" >/dev/null 2>&1 || true
    fi
}
trap cleanup EXIT INT TERM

gen_random_hex() {
    if command -v python3 >/dev/null 2>&1; then
        python3 -c "import secrets; print(secrets.token_hex(24))"
    elif command -v openssl >/dev/null 2>&1; then
        openssl rand -hex 24
    else
        LC_ALL=C od -An -N24 -tx1 /dev/urandom | tr -d ' \n'
    fi
}

pick_free_port() {
    if [[ -n "${NABDBOT_PG_PORT:-}" ]]; then
        echo "${NABDBOT_PG_PORT}"
        return
    fi
    if command -v python3 >/dev/null 2>&1; then
        python3 -c "import socket; s = socket.socket(); s.bind(('127.0.0.1', 0)); print(s.getsockname()[1]); s.close()"
    else
        echo "55432"
    fi
}

run_pytest() {
    if command -v python3 >/dev/null 2>&1 && python3 -m pytest --version >/dev/null 2>&1; then
        python3 -m pytest -v "${TEST_FILES[@]}"
    elif command -v pytest >/dev/null 2>&1; then
        pytest -v "${TEST_FILES[@]}"
    else
        if [[ "${STRICT_MODE}" == "1" ]]; then
            echo "[run_local] pytest is not installed and NABDBOT_STRICT_DB_TESTS=1; failing." >&2
            exit 1
        fi
        echo "[run_local] pytest is not installed; skipping test execution (install packages externally)." >&2
        exit 0
    fi
}

if ! command -v docker >/dev/null 2>&1 || ! docker info >/dev/null 2>&1; then
    if [[ "${STRICT_MODE}" == "1" ]]; then
        echo "[run_local] Docker is not available or daemon is not running and NABDBOT_STRICT_DB_TESTS=1; failing." >&2
        exit 1
    fi
    echo "[run_local] Docker is not available or daemon is not running; skipping local PostgreSQL container." >&2
    run_pytest
    exit $?
fi

PG_PORT="$(pick_free_port)"
SU_PASS="$(gen_random_hex)"
OWNER_PASS="$(gen_random_hex)"
APP_PASS="$(gen_random_hex)"
WORKER_PASS="$(gen_random_hex)"
AUDIT_PASS="$(gen_random_hex)"
ADMIN_PASS="$(gen_random_hex)"

echo "[run_local] Starting ephemeral PostgreSQL (${PG_IMAGE}) on 127.0.0.1:${PG_PORT}..."
docker run -d --rm \
    --name "${CONTAINER_NAME}" \
    -e "POSTGRES_USER=${PG_SUPERUSER}" \
    -e "POSTGRES_PASSWORD=${SU_PASS}" \
    -e "POSTGRES_DB=${PG_DB}" \
    -p "127.0.0.1:${PG_PORT}:5432" \
    "${PG_IMAGE}" >/dev/null
CONTAINER_STARTED=1

for _ in $(seq 1 30); do
    if docker exec "${CONTAINER_NAME}" pg_isready -U "${PG_SUPERUSER}" -d "${PG_DB}" >/dev/null 2>&1; then
        break
    fi
    sleep 1
done

if ! docker exec "${CONTAINER_NAME}" pg_isready -U "${PG_SUPERUSER}" -d "${PG_DB}" >/dev/null 2>&1; then
    echo "[run_local] PostgreSQL failed to become ready in time." >&2
    exit 1
fi

echo "[run_local] Applying migrations..."
for sql_file in \
    "${MIGRATIONS_DIR}/0001_roles.sql" \
    "${MIGRATIONS_DIR}/0002_core_tables.sql" \
    "${MIGRATIONS_DIR}/0003_rls.sql" \
    "${MIGRATIONS_DIR}/0004_auth_sessions.sql" \
    "${MIGRATIONS_DIR}/0005_approvals_gateway.sql" \
    "${MIGRATIONS_DIR}/0006_audit_recovery.sql" \
    "${MIGRATIONS_DIR}/0007_audit_hardening.sql" \
    "${MIGRATIONS_DIR}/0008_outbox_hardening.sql"; do
    docker exec -i "${CONTAINER_NAME}" \
        psql -v ON_ERROR_STOP=1 -U "${PG_SUPERUSER}" -d "${PG_DB}" < "${sql_file}"
done

echo "[run_local] Creating ephemeral test login users..."
docker exec -i "${CONTAINER_NAME}" \
    psql -v ON_ERROR_STOP=1 -U "${PG_SUPERUSER}" -d "${PG_DB}" >/dev/null <<SQL
BEGIN;
CREATE USER nabdbot_test_owner  WITH LOGIN PASSWORD '${OWNER_PASS}'  NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS INHERIT IN ROLE nabdbot_owner;
CREATE USER nabdbot_test_app    WITH LOGIN PASSWORD '${APP_PASS}'    NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS INHERIT IN ROLE nabdbot_app;
CREATE USER nabdbot_test_worker WITH LOGIN PASSWORD '${WORKER_PASS}' NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS INHERIT IN ROLE nabdbot_worker;
CREATE USER nabdbot_test_audit  WITH LOGIN PASSWORD '${AUDIT_PASS}'  NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS INHERIT IN ROLE nabdbot_audit;
CREATE USER nabdbot_test_admin  WITH LOGIN PASSWORD '${ADMIN_PASS}'  NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS INHERIT IN ROLE nabdbot_admin;
COMMIT;
SQL

export NABDBOT_TEST_SUPERUSER_DSN="postgresql://${PG_SUPERUSER}:${SU_PASS}@127.0.0.1:${PG_PORT}/${PG_DB}"
export NABDBOT_TEST_OWNER_DSN="postgresql://nabdbot_test_owner:${OWNER_PASS}@127.0.0.1:${PG_PORT}/${PG_DB}"
export NABDBOT_TEST_APP_DSN="postgresql://nabdbot_test_app:${APP_PASS}@127.0.0.1:${PG_PORT}/${PG_DB}"
export NABDBOT_TEST_WORKER_DSN="postgresql://nabdbot_test_worker:${WORKER_PASS}@127.0.0.1:${PG_PORT}/${PG_DB}"
export NABDBOT_TEST_AUDIT_DSN="postgresql://nabdbot_test_audit:${AUDIT_PASS}@127.0.0.1:${PG_PORT}/${PG_DB}"
export NABDBOT_TEST_ADMIN_DSN="postgresql://nabdbot_test_admin:${ADMIN_PASS}@127.0.0.1:${PG_PORT}/${PG_DB}"

echo "[run_local] Running pytest RLS isolation suite..."
run_pytest
