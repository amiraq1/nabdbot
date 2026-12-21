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
worker_container_id="$("${COMPOSE[@]}" ps -q worker)"
if [ -z "$worker_container_id" ]; then
  echo "Compose worker service has no container ID" >&2
  exit 1
fi
"${COMPOSE[@]}" exec -T worker python - <<'PY'
import os
import stat
from pathlib import Path

from backend.app.egress.policy import load_egress_policy

path = Path("/srv/nabdbot/config/timings.json")
if os.geteuid() != 10001:
    raise SystemExit(f"worker policy probe must run as UID 10001; got {os.geteuid()}")
for directory in (Path("/srv"), Path("/srv/nabdbot"), path.parent):
    directory_metadata = directory.stat()
    directory_mode = stat.S_IMODE(directory_metadata.st_mode)
    searchable = os.access(directory, os.X_OK, effective_ids=True)
    print(
        f"OBSERVED worker_policy_directory={directory} "
        f"uid={directory_metadata.st_uid} mode={directory_mode:04o} "
        f"searchable={str(searchable).lower()}"
    )
    if not searchable:
        raise SystemExit(f"worker UID 10001 cannot traverse {directory}")
    if directory == path.parent and directory_mode != 0o555:
        raise SystemExit(f"worker policy directory must be read-only mode=0{directory_mode:o}")
try:
    metadata = path.stat()
except PermissionError as exc:
    directory = path.parent.stat()
    directory_mode = stat.S_IMODE(directory.st_mode)
    raise SystemExit(
        "worker policy path is inaccessible: "
        f"euid={os.geteuid()} config_dir_uid={directory.st_uid} "
        f"config_dir_mode={directory_mode:04o}"
    ) from exc
mode = stat.S_IMODE(metadata.st_mode)
if os.geteuid() != 10001 or metadata.st_uid != 10001:
    raise SystemExit(f"worker policy owner mismatch: euid={os.geteuid()} uid={metadata.st_uid}")
if mode != 0o444 or mode & 0o222:
    raise SystemExit(f"worker policy is not read-only mode=0{mode:o}")
policy = load_egress_policy()
print(
    "OBSERVED worker_policy_loaded=true "
    f"uid={metadata.st_uid} mode={mode:04o} "
    f"allowed_ports={','.join(map(str, sorted(policy.allowed_ports)))}"
)
PY
worker_stability_start="$(date +%s)"
for attempt in $(seq 1 60); do
  worker_runtime_state="$(docker inspect --format '{{.State.Running}}|{{.RestartCount}}|{{if .State.Health}}{{.State.Health.Status}}{{else}}none{{end}}' "$worker_container_id")"
  IFS='|' read -r worker_running worker_restart_count worker_health <<< "$worker_runtime_state"
  if [ "$worker_running" != "true" ] || [ "$worker_restart_count" != "0" ]; then
    echo "Compose worker stability failed at second $attempt: running=$worker_running restart_count=$worker_restart_count health=$worker_health" >&2
    exit 1
  fi
  if [ "$worker_health" != "none" ] && [ "$worker_health" != "healthy" ]; then
    echo "Compose worker healthcheck is not healthy at second $attempt: $worker_health" >&2
    exit 1
  fi
  sleep 1
done
worker_stability_duration=$(( $(date +%s) - worker_stability_start ))
if [ "$worker_stability_duration" -lt 60 ]; then
  echo "Compose worker was monitored for only ${worker_stability_duration}s; expected at least 60s" >&2
  exit 1
fi
printf 'OBSERVED worker_stability=%ss running=true health=%s restart_count=0\n' \
  "$worker_stability_duration" "$worker_health"

"${COMPOSE[@]}" exec -T worker python - \
  < infra/scripts/ci_worker_cycle_probe.py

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
printf 'Compose smoke passed: two migration runs, worker outbox cycle, worker stability, PostgreSQL TLS/role sessions, proxy HTTPS health=200 and unknown-path=404, and backend/worker egress probes. DNS status recorded; this is not a Zero Egress claim.\n'
