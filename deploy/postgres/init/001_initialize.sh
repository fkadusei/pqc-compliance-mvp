#!/bin/sh
set -eu

if [ -z "${PQC_POSTGRES_APP_PASSWORD:-}" ]; then
  echo "PQC_POSTGRES_APP_PASSWORD is required" >&2
  exit 1
fi
if [ "${POSTGRES_PASSWORD:-}" = "replace-with-a-long-random-development-password" ]; then
  echo "replace the example PQC_POSTGRES_ADMIN_PASSWORD before starting PostgreSQL" >&2
  exit 1
fi
if [ "$PQC_POSTGRES_APP_PASSWORD" = "replace-with-a-different-long-random-development-password" ]; then
  echo "replace the example PQC_POSTGRES_APP_PASSWORD before starting PostgreSQL" >&2
  exit 1
fi

psql --set=ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" \
  --set=app_password="$PQC_POSTGRES_APP_PASSWORD" <<'SQL'
SELECT format(
  'CREATE ROLE pqcscan_app LOGIN PASSWORD %L NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT',
  :'app_password'
) WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'pqcscan_app') \gexec
SQL

psql --set=ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" <<'SQL'
CREATE TABLE IF NOT EXISTS schema_migrations (
  version text PRIMARY KEY,
  checksum text NOT NULL CHECK (checksum ~ '^sha256:[0-9a-f]{64}$'),
  applied_at timestamptz NOT NULL DEFAULT now()
);
SQL

for migration_path in /pqcscan-migrations/*.sql; do
  migration_version=$(basename "$migration_path")
  migration_checksum="sha256:$(sha256sum "$migration_path" | cut -d ' ' -f 1)"
  recorded_checksum=$(psql --tuples-only --no-align --set=ON_ERROR_STOP=1 \
    --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" \
    --set=migration_version="$migration_version" \
    --command="SELECT checksum FROM schema_migrations WHERE version=:'migration_version'")
  if [ -n "$recorded_checksum" ]; then
    if [ "$recorded_checksum" != "$migration_checksum" ]; then
      echo "migration checksum mismatch for $migration_version" >&2
      exit 1
    fi
    continue
  fi
  psql --set=ON_ERROR_STOP=1 --single-transaction --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" \
    --set=migration_version="$migration_version" --set=migration_checksum="$migration_checksum" \
    --file="$migration_path" \
    --command="INSERT INTO schema_migrations(version,checksum) VALUES(:'migration_version',:'migration_checksum')"
done

psql --set=ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" \
  --set=db_name="$POSTGRES_DB" <<'SQL'
GRANT CONNECT ON DATABASE :"db_name" TO pqcscan_app;
SQL
