#!/bin/sh
set -eu

: "${MIGRATION_DATABASE_URL:?Set MIGRATION_DATABASE_URL to the TLS bootstrap DSN}"
: "${POSTGRES_BOOTSTRAP_PASSWORD:?Set the bootstrap password from a secret store}"
: "${NABDBOT_APP_DB_PASSWORD:?Set the app-login password from a secret store}"
: "${NABDBOT_ADMIN_DB_PASSWORD:?Set the admin-login password from a secret store}"
: "${NABDBOT_WORKER_DB_PASSWORD:?Set the worker-login password from a secret store}"

MIGRATIONS_DIR=${MIGRATIONS_DIR:-backend/db/migrations}
PROVISION_SQL=${PROVISION_SQL:-infra/scripts/provision_runtime_roles.sql}
PSQL=${PSQL:-psql}
export PGPASSWORD="$POSTGRES_BOOTSTRAP_PASSWORD"

if [ ! -d "$MIGRATIONS_DIR" ]; then
  echo "Migration directory does not exist: $MIGRATIONS_DIR" >&2
  exit 2
fi
if [ ! -f "$PROVISION_SQL" ]; then
  echo "Role provisioner SQL does not exist: $PROVISION_SQL" >&2
  exit 2
fi

found_roles_migration=0
for sql_file in "$MIGRATIONS_DIR"/*.sql; do
  [ -f "$sql_file" ] || continue
  "$PSQL" "$MIGRATION_DATABASE_URL" --no-psqlrc --set=ON_ERROR_STOP=1 --file="$sql_file"
  if [ "${sql_file##*/}" = "0001_roles.sql" ]; then
    "$PSQL" "$MIGRATION_DATABASE_URL" --no-psqlrc --set=ON_ERROR_STOP=1 \
      --file="$PROVISION_SQL"
    found_roles_migration=1
  fi
done

if [ "$found_roles_migration" -ne 1 ]; then
  echo "Required role migration 0001_roles.sql was not found" >&2
  exit 2
fi
