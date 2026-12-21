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

"$PSQL" "$MIGRATION_DATABASE_URL" --no-psqlrc --set=ON_ERROR_STOP=1 --command='
CREATE TABLE IF NOT EXISTS public.nabdbot_schema_migrations (
  migration_name text PRIMARY KEY,
  applied_at timestamptz NOT NULL DEFAULT now()
);'

migration_sql_tmp=$(mktemp /tmp/nabdbot-migration.XXXXXX)
trap 'rm -f "$migration_sql_tmp"' EXIT

found_roles_migration=0
for sql_file in "$MIGRATIONS_DIR"/*.sql; do
  [ -f "$sql_file" ] || continue
  migration_name=${sql_file##*/}
  case "$migration_name" in
    *[!a-zA-Z0-9_.-]*|'')
      echo "Invalid migration filename: $migration_name" >&2
      exit 2
      ;;
  esac
  migration_applied=$(
    "$PSQL" "$MIGRATION_DATABASE_URL" --no-psqlrc --set=ON_ERROR_STOP=1 \
      --tuples-only --no-align --quiet \
      --command="SELECT EXISTS (SELECT 1 FROM public.nabdbot_schema_migrations WHERE migration_name = '$migration_name');"
  )

  if [ "$migration_applied" = "t" ]; then
    echo "Skipping already-applied migration: $migration_name"
  else
    {
      printf 'BEGIN;\n'
      # The repository migrations already have top-level BEGIN/COMMIT statements.
      # Fold each file and its ledger insert into one transaction to avoid a replay gap.
      sed -e '/^BEGIN;$/d' -e '/^COMMIT;$/d' "$sql_file"
      printf 'RESET ROLE;\n'
      printf '%s\n' "INSERT INTO public.nabdbot_schema_migrations (migration_name) VALUES ('$migration_name');"
      printf 'COMMIT;\n'
    } > "$migration_sql_tmp"
    "$PSQL" "$MIGRATION_DATABASE_URL" --no-psqlrc --set=ON_ERROR_STOP=1 \
      --file="$migration_sql_tmp"
  fi

  if [ "$migration_name" = "0001_roles.sql" ]; then
    # Reapply credential/grant provisioning even when the schema migration is skipped.
    "$PSQL" "$MIGRATION_DATABASE_URL" --no-psqlrc --set=ON_ERROR_STOP=1 \
      --file="$PROVISION_SQL"
    found_roles_migration=1
  fi
done

if [ "$found_roles_migration" -ne 1 ]; then
  echo "Required role migration 0001_roles.sql was not found" >&2
  exit 2
fi
