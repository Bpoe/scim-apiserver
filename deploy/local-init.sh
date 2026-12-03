#!/bin/sh
set -eu

directory=$(realpath "${SCIM_LOCAL_DIR:-local}")
docker compose up -d --wait db
docker compose run --rm --no-deps -T \
    -e SCIM_DATABASE_URL_FILE=/run/scim-deploy/database \
    -e SCIM_RUNTIME_ROLE=scim_runtime \
    -v "$directory/migration-db:/run/scim-deploy/database:ro" \
    scim-apiserver migrate
docker compose run --rm --no-deps -T \
    -e SCIM_DATABASE_URL_FILE=/run/scim-deploy/database \
    -e SCIM_BOOTSTRAP_FILE=/run/scim-deploy/operator \
    -v "$directory/migration-db:/run/scim-deploy/database:ro" \
    -v "$directory/operator.json:/run/scim-deploy/operator:ro" \
    scim-apiserver bootstrap
docker compose up -d --wait scim-apiserver
