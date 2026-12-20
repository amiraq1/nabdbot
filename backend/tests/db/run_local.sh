#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../../.." && pwd)"
export PYTHONPATH="${REPO_ROOT}/backend${PYTHONPATH:+:${PYTHONPATH}}"
MIGRATIONS_DIR="${REPO_ROOT}/backend/db/migrations"
TEST_DIR="${REPO_ROOT}/backend/tests/db"
mapfile -t TEST_FILES < <(find "${TEST_DIR}" -maxdepth 1 -type f -name 'test_*.py' -print | sort)

PG_IMAGE="${NABDBOT_PG_IMAGE:-postgres:16-alpine}"
PG_DB="nabdbot_test"
PG_SUPERUSER="nabdbot_bootstrap"
CONTAINER_NAME="nabdbot-pg-rls-test-$$"
CONTAINER_STARTED=0
LOCAL_CLUSTER_STARTED=0
LOCAL_DATA_DIR=""
LOCAL_PG_BIN=""
LOCAL_PG_CTL_WRAPPER=""
STRICT_MODE="${NABDBOT_STRICT_DB_TESTS:-0}"

cleanup() {
    local result=$?
    trap - EXIT INT TERM
    if [[ "${CONTAINER_STARTED}" -eq 1 ]]; then
        if docker stop -t 10 "${CONTAINER_NAME}" >/dev/null 2>&1; then
            echo "[run_local] Clean PostgreSQL container shutdown complete: ${CONTAINER_NAME}"
        else
            echo "[run_local] PostgreSQL container was already stopped: ${CONTAINER_NAME}"
        fi
    fi
    if [[ "${LOCAL_CLUSTER_STARTED}" -eq 1 ]]; then
        if run_as_postgres "${LOCAL_PG_BIN}/pg_ctl" -D "${LOCAL_DATA_DIR}" -m fast -w stop >/dev/null; then
            echo "[run_local] Clean PostgreSQL 16 cluster shutdown complete: ${LOCAL_DATA_DIR}"
        else
            echo "[run_local] PostgreSQL 16 cluster shutdown failed: ${LOCAL_DATA_DIR}" >&2
            result=1
        fi
        if sudo rm -rf -- "${LOCAL_DATA_DIR}"; then
            echo "[run_local] Disposable cluster data removed: ${LOCAL_DATA_DIR}"
        else
            echo "[run_local] Disposable cluster data cleanup failed: ${LOCAL_DATA_DIR}" >&2
            result=1
        fi
    fi
    if [[ -n "${LOCAL_PG_CTL_WRAPPER}" ]]; then
        rm -f -- "${LOCAL_PG_CTL_WRAPPER}"
    fi
    exit "${result}"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

gen_random_hex() {
    if command -v python3 >/dev/null 2>&1; then
        python3 -c "import secrets; print(secrets.token_hex(24))"
    elif command -v openssl >/dev/null 2>&1; then
        openssl rand -hex 24
    else
        LC_ALL=C od -An -N24 -tx1 /dev/urandom | tr -d ' \\n'
    fi
}

pick_free_port() {
    if [[ -n "${NABDBOT_PG_PORT:-}" ]]; then
        echo "${NABDBOT_PG_PORT}"
    elif command -v python3 >/dev/null 2>&1; then
        python3 -c "import socket; s = socket.socket(); s.bind(('127.0.0.1', 0)); print(s.getsockname()[1]); s.close()"
    else
        echo "55432"
    fi
}

run_as_postgres() {
    if command -v sudo >/dev/null 2>&1; then
        sudo -u postgres -- "$@"
    else
        runuser -u postgres -- "$@"
    fi
}

PG_PORT="$(pick_free_port)"
SU_PASS="$(gen_random_hex)"
OWNER_PASS="$(gen_random_hex)"
APP_PASS="$(gen_random_hex)"
WORKER_PASS="$(gen_random_hex)"
AUDIT_PASS="$(gen_random_hex)"
ADMIN_PASS="$(gen_random_hex)"

if command -v docker >/dev/null 2>&1 && docker info >/dev/null 2>&1 \
    && { [[ "${STRICT_MODE}" != "1" ]] \
        || [[ ! -x /usr/lib/postgresql/16/bin/initdb || ! -x /usr/lib/postgresql/16/bin/pg_ctl ]]; }; then
    echo "[run_local] Starting ephemeral PostgreSQL (${PG_IMAGE}) on 127.0.0.1:${PG_PORT}..."
    docker run -d --rm \
        --name "${CONTAINER_NAME}" \
        -e "POSTGRES_USER=${PG_SUPERUSER}" \
        -e "POSTGRES_PASSWORD=${SU_PASS}" \
        -e "POSTGRES_DB=${PG_DB}" \
        -p "127.0.0.1:${PG_PORT}:5432" \
        "${PG_IMAGE}" >/dev/null
    CONTAINER_STARTED=1
    PG_MODE="docker"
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
elif [[ -x /usr/lib/postgresql/16/bin/initdb && -x /usr/lib/postgresql/16/bin/pg_ctl ]] \
    && getent passwd postgres >/dev/null 2>&1; then
    LOCAL_PG_BIN="/usr/lib/postgresql/16/bin"
    LOCAL_DATA_DIR="$(mktemp -d /tmp/nabdbot-pg16-XXXXXX)"
    sudo chown postgres:postgres "${LOCAL_DATA_DIR}"
    echo "[run_local] Docker unavailable; initializing disposable PostgreSQL 16 cluster in ${LOCAL_DATA_DIR}."
    run_as_postgres "${LOCAL_PG_BIN}/initdb" -D "${LOCAL_DATA_DIR}" -U "${PG_SUPERUSER}" \
        --auth-local=trust --auth-host=trust --encoding=UTF8 --no-locale >/dev/null
    run_as_postgres "${LOCAL_PG_BIN}/pg_ctl" -D "${LOCAL_DATA_DIR}" \
        -l "${LOCAL_DATA_DIR}/postgres.log" -o "-h 127.0.0.1 -p ${PG_PORT}" -w start >/dev/null
    LOCAL_CLUSTER_STARTED=1
    PG_MODE="local"
    run_as_postgres "${LOCAL_PG_BIN}/createdb" -h 127.0.0.1 -p "${PG_PORT}" -U "${PG_SUPERUSER}" "${PG_DB}"
else
    if [[ "${STRICT_MODE}" == "1" ]]; then
        echo "[run_local] Docker and PostgreSQL 16 initdb/pg_ctl are unavailable while strict DB tests are required." >&2
        exit 1
    fi
    echo "[run_local] Docker and PostgreSQL 16 are unavailable; cannot create a disposable DB cluster." >&2
    exit 1
fi

run_psql() {
    if [[ "${PG_MODE}" == "docker" ]]; then
        docker exec -i "${CONTAINER_NAME}" psql -v ON_ERROR_STOP=1 -U "${PG_SUPERUSER}" -d "${PG_DB}" "$@"
    else
        "${LOCAL_PG_BIN}/psql" -v ON_ERROR_STOP=1 -h 127.0.0.1 -p "${PG_PORT}" \
            -U "${PG_SUPERUSER}" -d "${PG_DB}" "$@"
    fi
}

echo "[run_local] Applying migrations to PostgreSQL 16..."
for sql_file in "${MIGRATIONS_DIR}"/[0-9][0-9][0-9][0-9]_*.sql; do
    run_psql < "${sql_file}"
done

echo "[run_local] Creating ephemeral test login users..."
run_psql >/dev/null <<SQL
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

if [[ "${PG_MODE}" == "local" ]]; then
    export NABDBOT_TEST_PG_DATA_DIR="${LOCAL_DATA_DIR}"
    if [[ "$(id -un)" == "postgres" ]]; then
        export NABDBOT_TEST_PG_CTL="${LOCAL_PG_BIN}/pg_ctl"
    else
        LOCAL_PG_CTL_WRAPPER="$(mktemp /tmp/nabdbot-pgctl-as-postgres-XXXXXX)"
        printf '#!/usr/bin/env bash\nexec sudo -u postgres -- "%s" "$@"\n' \
            "${LOCAL_PG_BIN}/pg_ctl" > "${LOCAL_PG_CTL_WRAPPER}"
        chmod 755 "${LOCAL_PG_CTL_WRAPPER}"
        export NABDBOT_TEST_PG_CTL="${LOCAL_PG_CTL_WRAPPER}"
    fi
fi

echo "[run_local] Running full PostgreSQL DB test directory (${#TEST_FILES[@]} test modules) with pytest -v..."
if command -v python3 >/dev/null 2>&1 && python3 -m pytest --version >/dev/null 2>&1; then
    python3 -m pytest -v "${TEST_FILES[@]}"
elif command -v pytest >/dev/null 2>&1; then
    pytest -v "${TEST_FILES[@]}"
else
    echo "[run_local] pytest is not installed; strict DB test execution cannot continue." >&2
    exit 1
fi
