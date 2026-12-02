# Operating scim-apiserver

## Local installation

Run these commands from the repository root with Docker Compose and OpenSSL.

```sh
./deploy/local-secrets.sh
docker compose build scim-apiserver
./deploy/local-init.sh
curl --fail --silent --show-error --cacert local/tls.crt \
  --netrc-file local/operator.netrc \
  -H 'Accept: application/scim+json' https://localhost:8443/v2/Me
```

The script generates a self-signed server certificate for `localhost` and the example client trusts that certificate directly. It creates a private `local/` directory and refuses to overwrite an existing one. It starts PostgreSQL, applies migrations, initializes the operator and starts the API using a restricted PostgreSQL login. PostgreSQL has no published port. The HTTPS port binds to loopback. The database volume persists across restarts. Use `SCIM_HOST_PORT` and a corresponding `SCIM_PUBLIC_BASE_URL` to choose a different published port.

The operator is `operator@identity.invalid` in this example. Provision the first ordinary tenant using the [administrative API](API.md). For a disposable installation, the [HTTPS harness](#verification) provisions and exercises two tenants automatically.

## Deploying the executable

Build with Go 1.26.11 or a newer patched toolchain and run with PostgreSQL 17 or newer built with ICU and a UTF-8 database. The sample PostgreSQL image includes ICU. Use a dedicated database. The deployment database role should own it and its schema. Give the runtime role only database connect and the schema/table permissions installed by `migrate`. Store secrets in mounted files readable only by the relevant identities. Use PostgreSQL TLS with `sslmode=verify-full` for a remote database and restrict database access to the runtime and deployment environments.

```sh
go build -o bin/scim-apiserver ./cmd/scim-apiserver

SCIM_DATABASE_URL_FILE=/run/scim-deploy/database \
  SCIM_RUNTIME_ROLE=scim_runtime bin/scim-apiserver migrate

SCIM_DATABASE_URL_FILE=/run/scim-deploy/database \
  SCIM_BOOTSTRAP_FILE=/run/scim-deploy/operator.json bin/scim-apiserver bootstrap

SCIM_DATABASE_URL_FILE=/run/scim/runtime-database \
  SCIM_PUBLIC_BASE_URL=https://identity.example.com/v2 \
  SCIM_TLS_CERT_FILE=/run/scim/tls.crt SCIM_TLS_KEY_FILE=/run/scim/tls.key \
  bin/scim-apiserver
```

The database roles must exist before migration. Create them using your database deployment tooling. The runtime role needs `LOGIN` and `CONNECT` on the target database. In a dedicated installation revoke schema creation privileges from `PUBLIC`. Use the migration owner for `migrate`, `bootstrap` and emergency `recover`. Migration and runtime secrets should be mounted into their respective deployment processes only.

The operator file contains `userName`, `password` and optionally `displayName`. Use an account in the reserved `identity.invalid` domain. Provision the file using a secret manager or an access-controlled deployment workflow. Initialization reads the secret only if the database needs its first platform operator. A repeated bootstrap preserves existing credentials. Apart from startup bootstrap in a deployment configured with a bootstrap file, runtime startup requires an initialized operator. It also requires the exact migration set expected by the executable.

Configure ingress to strip the public prefix before forwarding and to connect to the service over verified TLS. For example, use `SCIM_PUBLIC_BASE_URL=https://identity.example.com/scim/v2` and forward `/scim/v2/Users` as `/v2/Users`. Preserve escaped schema identifiers when forwarding. The configured base determines Location, meta.location and reference URLs. The service ignores forwarding headers. Its source limiter uses the TCP peer, so traffic through a common proxy shares a source bucket. Configure client-level throttling at that proxy if needed.

Use a TCP or process liveness probe. For readiness, run `scim-apiserver ready` with the serving database secret. It checks database connectivity, migration versions and the initialized operator. The HTTP listener supports TLS 1.2 and 1.3 and requires TLS for application requests. Read-header, read, write and idle timeouts are 5, 15, 30 and 60 seconds. Request bodies are limited to 1 MiB and the HTTP header limit is 32 KiB.

## Configuration

| Setting | Default or meaning |
| --- | --- |
| `SCIM_DATABASE_URL_FILE` or `SCIM_DATABASE_URL` | PostgreSQL connection string. Set one. Prefer the file. |
| `SCIM_LISTEN` | `:8443` |
| `SCIM_PUBLIC_BASE_URL` | Required for serving. HTTPS URL ending in `/v2`. |
| `SCIM_TLS_CERT_FILE`, `SCIM_TLS_KEY_FILE` | Required PEM certificate chain and private key for serving. |
| `SCIM_BOOTSTRAP_FILE` | Operator credential file for initialization or out-of-band recovery. |
| `SCIM_RUNTIME_ROLE` | Existing runtime DB role to grant serving permissions during migration. |
| `SCIM_PASSWORD_MAX_BYTES` | 1024 UTF-8 bytes after PRECIS. Accepted range 256–4096. |
| `SCIM_ARGON_MEMORY_KIB`, `SCIM_ARGON_PASSES`, `SCIM_ARGON_LANES` | 65536 KiB, 3 passes, 4 lanes. |
| `SCIM_ARGON_CONCURRENCY` | Four concurrent derivations by default. Argon2 work has a process-wide 512 MiB memory budget. |
| `SCIM_RATE_ACCOUNT`, `SCIM_RATE_SOURCE` | Eight failures per canonical account and 32 per transport peer in each window. |
| `SCIM_RATE_WINDOW_SECONDS`, `SCIM_RATE_KEYS` | 60-second window and at most 16,384 limiter keys by default. |
| `SCIM_AUDIT_RETENTION_DAYS` | 365. Old audit events are pruned at startup and hourly. |

Passwords require at least 15 Unicode code points after preparation. Preparation applies PRECIS OpaqueString, preserves case and space, and rejects oversized passwords. Successful authentication upgrades stored Argon2id parameters that trail policy. Measure the default cost on deployment hardware with the benchmark below before adjusting concurrency.

Application logs are JSON with server-generated request IDs, status and latency. A per-process cumulative log record reports response classes and latency buckets every minute. Latency buckets end at 10, 50, 100, 250 and 1,000 ms, followed by an overflow bucket. SQL audit events record authenticated mutations, failed privileged actions and authentication outcomes when the database is available. Throttled requests and database outages appear in request logs. For PostgreSQL, use the Compose logging settings or their equivalent, including `log_error_verbosity=terse`, `log_parameter_max_length_on_error=0` and `log_min_error_statement=panic`. Keep statement and parameter logging disabled. Configure ingress logs and alerts to exclude request bodies, authorization headers and raw query strings. [PostgreSQL logging settings](https://www.postgresql.org/docs/17/runtime-config-logging.html)

## Upgrades, backup and restore

The service embeds numbered SQL migrations. Deploy schema changes with the same executable used to serve. Back up PostgreSQL, stop the serving process, run `migrate` with the deployment role and configured runtime role, and start the new version. A migration transaction uses an advisory lock and records each applied file's checksum. Preserve applied migration files. The server rejects older, newer or mismatched migration sets.

Use the PostgreSQL backup facilities for a consistent encrypted backup. The archive includes password hashes and directory data. Restrict access, encrypt it, and retain it according to the deployment's backup policy. Recreate required PostgreSQL roles and permissions on a recovery host using your deployment tooling. Supply connection settings through libpq environment configuration or password files. Match the effective migration owner and use an empty destination database.

```sh
umask 077
pg_dump --format=custom --file=directory.pgdump
# Set libpq connection settings to the empty recovery database first.
pg_restore --exit-on-error --single-transaction --dbname="$PGDATABASE" directory.pgdump
```

After restore, verify or apply schema migrations with the deployment owner, refresh runtime grants, and perform the readiness check using the runtime credential. Verify that operator and representative consumer credentials still work and that `/v2/Me` returns their original user and tenant UUIDs. PostgreSQL restores the stored credential hashes, UUIDs, tenant associations, memberships, audit history and migration checksums.

## Lost platform operator credentials

Use access-controlled deployment credentials and the same executable out of band. Mount a new secret file containing the existing operator's qualified login and the new password. Run the following command as an authorized deployment operator.

```sh
SCIM_DATABASE_URL_FILE=/run/scim-deploy/database \
  SCIM_BOOTSTRAP_FILE=/run/scim-deploy/emergency-operator.json \
  bin/scim-apiserver recover
```

The command rotates that operator's Argon2id credential in place, reactivates the account if needed, and records an audit event. The operator UUID stays the same. Confirm the new credential through `/v2/Me` and retire the emergency secret mount. Use the platform recovery REST endpoint for ordinary tenant administrators.

## Verification

```sh
go test ./...
go build ./...
go vet ./...
go test -run '^$' -bench PasswordVerification -benchmem ./internal/authn
docker compose config --quiet
docker compose build scim-apiserver
```

For database integration tests, supply `SCIM_TEST_DATABASE_URL` for a local PostgreSQL instance and a test login with privileges to create disposable databases. Install `pg_dump` and `pg_restore` from the matching PostgreSQL major version. The backup test also uses libpq connection environment variables for TLS settings if required. The integration tests skip when the test connection string is absent.

```sh
SCIM_TEST_DATABASE_URL='host=/path/to/private/socket dbname=postgres' go test -count=1 -race ./...
```

For a temporary local instance, make the matching PostgreSQL server binaries available on PATH and run this as an unprivileged user. The socket is inside a private directory and TCP is disabled.

```sh
set -eu
test_pg=$(mktemp -d)
trap 'pg_ctl -D "$test_pg/data" -m fast -w stop >/dev/null 2>&1 || true; rm -rf -- "$test_pg"' EXIT
mkdir -m 700 "$test_pg/socket"
initdb -D "$test_pg/data" --no-locale --encoding=UTF8 \
  --auth-local=trust --auth-host=reject
pg_ctl -D "$test_pg/data" -l "$test_pg/postgres.log" \
  -o "-c listen_addresses='' -k $test_pg/socket -p 55432 -c unix_socket_permissions=0700" -w start
SCIM_TEST_DATABASE_URL="host=$test_pg/socket port=55432 dbname=postgres sslmode=disable" \
  go test -count=1 -race ./...
```

Run the independent Python 3 protocol harness against a disposable, freshly initialized Compose deployment. It sends HTTPS requests using the standard library, exercises the REST and SCIM interfaces, then removes the test tenants.

```sh
python3 test/protocol/check.py
```

Use `--origin`, `--base`, `--ca` and `--operator-file` for other endpoints, a prefixed ingress or alternate secret paths.
