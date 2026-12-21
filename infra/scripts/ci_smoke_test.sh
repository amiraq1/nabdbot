#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT_DIR"
if [[ -e infra/.env || -e infra/secrets ]]; then
  echo "Refusing to run smoke cleanup over existing infra/.env or infra/secrets" >&2
  exit 1
fi
COMPOSE=(docker compose --project-name nabdbot-ci --profile ops --env-file infra/.env -f infra/docker-compose.yml)
generated_local_secrets=0

cleanup() {
  local status=$?
  trap - EXIT
  if [[ "$status" -ne 0 ]]; then
    echo "Compose smoke failed with status $status; collecting diagnostics" >&2
    "${COMPOSE[@]}" ps --all >&2 || true
    "${COMPOSE[@]}" logs --no-color --tail=120 postgres migrate backend worker egress-proxy proxy >&2 || true
  fi
  "${COMPOSE[@]}" down --volumes --remove-orphans >/dev/null 2>&1 || true
  if [[ "$generated_local_secrets" -eq 1 ]]; then
    rm -f infra/.env
    rm -rf infra/secrets
  fi
  exit "$status"
}
trap cleanup EXIT

bash infra/scripts/generate_local_secrets.sh
generated_local_secrets=1
"${COMPOSE[@]}" build backend worker egress-proxy
"${COMPOSE[@]}" up -d postgres
"${COMPOSE[@]}" run --rm migrate
"${COMPOSE[@]}" run --rm migrate
"${COMPOSE[@]}" up -d backend proxy

for attempt in $(seq 1 60); do
  if "${COMPOSE[@]}" ps --status running --services | grep -qx backend \
    && curl --insecure --silent --show-error --fail https://localhost:8443/healthz >/dev/null 2>&1; then
    break
  fi
  if [ "$attempt" -eq 60 ]; then
    "${COMPOSE[@]}" ps --all
    "${COMPOSE[@]}" logs --no-color --tail=120 postgres migrate backend worker egress-proxy proxy
    echo "Compose smoke services did not become healthy" >&2
    exit 1
  fi
  sleep 2
done

"${COMPOSE[@]}" exec -T backend python - \
  NABDBOT_DATABASE_URL NABDBOT_SECURITY_FLOOR_ADMIN_DATABASE_URL \
  < infra/scripts/check_runtime_roles.py
"${COMPOSE[@]}" run --rm --no-deps --entrypoint python worker - NABDBOT_WORKER_DATABASE_URL \
  < infra/scripts/check_runtime_roles.py
"${COMPOSE[@]}" up -d worker
for attempt in $(seq 1 5); do
  if ! "${COMPOSE[@]}" ps --status running --services | grep -qx worker; then
    if [ "$attempt" -eq 5 ]; then
      echo "Compose worker service did not remain running after startup" >&2
      exit 1
    fi
  fi
  sleep 1
done

"${COMPOSE[@]}" exec -T -e NABDBOT_EGRESS_SERVICE=backend backend python - \
  https://accounts.google.com/ example.com \
  < infra/scripts/ci_egress_runtime_probe.py
"${COMPOSE[@]}" exec -T -e NABDBOT_EGRESS_SERVICE=worker worker python - \
  https://example.com/ 127.0.0.1 \
  < infra/scripts/ci_egress_runtime_probe.py

health_status="$(curl --insecure --silent --show-error --output /dev/null --write-out '%{http_code}' https://localhost:8443/healthz)"
[ "$health_status" = 200 ] || { echo "Expected HTTPS /healthz=200, got $health_status" >&2; exit 1; }
not_found_status="$(curl --insecure --silent --show-error --output /dev/null --write-out '%{http_code}' https://localhost:8443/infra-smoke-not-found)"
[ "$not_found_status" = 404 ] || { echo "Expected HTTPS unknown path=404, got $not_found_status" >&2; exit 1; }
printf 'Compose smoke passed: two migration runs, PostgreSQL TLS/role sessions, proxy HTTPS health=200 and unknown-path=404, and backend/worker isolated egress probes.\n'
