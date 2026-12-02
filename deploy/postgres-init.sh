#!/bin/sh
set -eu

psql --no-psqlrc --quiet --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" --set ON_ERROR_STOP=1 <<'SQL'
BEGIN;
CREATE ROLE scim_migrator LOGIN;
CREATE ROLE scim_runtime LOGIN;
DO $roles$
BEGIN
    EXECUTE format('ALTER ROLE scim_migrator PASSWORD %L', rtrim(pg_read_file('/run/secrets/migration-password'), E'\r\n'));
    EXECUTE format('ALTER ROLE scim_runtime PASSWORD %L', rtrim(pg_read_file('/run/secrets/runtime-password'), E'\r\n'));
EXCEPTION WHEN OTHERS THEN
    RAISE EXCEPTION 'cannot initialize database login credentials';
END;
$roles$;
ALTER DATABASE scim OWNER TO scim_migrator;
REVOKE CONNECT, TEMPORARY ON DATABASE scim FROM PUBLIC;
GRANT CONNECT ON DATABASE scim TO scim_runtime;
REVOKE ALL ON SCHEMA public FROM PUBLIC;
COMMIT;
SQL
