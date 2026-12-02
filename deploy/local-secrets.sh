#!/bin/sh
set -eu
umask 077

destination=${SCIM_LOCAL_DIR:-local}
mkdir -m 700 "$destination"
for role in postgres migration runtime; do
    openssl rand -hex 32 > "$destination/$role-password"
done
for role in migration runtime; do
    database_role=scim_runtime
    if [ "$role" = migration ]; then
        database_role=scim_migrator
    fi
    secret=$(cat "$destination/$role-password")
    printf 'postgresql://%s:%s@db/scim?sslmode=disable\n' "$database_role" "$secret" > "$destination/$role-db"
done
secret=$(openssl rand -hex 24)
printf '{"userName":"operator@identity.invalid","password":"%s"}\n' "$secret" > "$destination/operator.json"
printf 'machine localhost login operator@identity.invalid password %s\n' "$secret" > "$destination/operator.netrc"

openssl req -x509 -newkey rsa:3072 -sha256 -nodes -days 30 -subj /CN=localhost \
    -addext 'subjectAltName=DNS:localhost,IP:127.0.0.1' \
    -keyout "$destination/tls.key" -out "$destination/tls.crt" 2> "$destination/tls-generate.log"
# Compose bind-mounts secrets with host permissions. The parent directory remains private.
chmod 0444 "$destination/"*-password "$destination/"*-db "$destination/operator.json" "$destination/tls.key" "$destination/tls.crt"
