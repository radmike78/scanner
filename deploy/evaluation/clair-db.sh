#!/bin/sh
# This PostgreSQL cluster belongs only to the isolated Clair pair.
set -eu
umask 077
base=/var/lib/postgresql/data
export PGDATA="$base/cluster" PGHOST=/tmp
socket=/var/run/postgresql
if [ ! -f "$PGDATA/PG_VERSION" ]; then
    initdb --no-locale -E UTF8 --auth-local=peer --auth-host=reject >/dev/null
fi
# Do not expose the bootstrap superuser to the shared socket.
printf 'local all postgres peer\n' > "$PGDATA/pg_hba.conf"
pg_ctl -w -l /tmp/init.log -o "-c listen_addresses='' -k /tmp" start >/dev/null
trap 'pg_ctl -w -m fast stop >/dev/null' EXIT
psql -Xq -v ON_ERROR_STOP=1 -d postgres <<'SQL'
SELECT 'CREATE ROLE clair LOGIN' WHERE NOT EXISTS (SELECT FROM pg_roles WHERE rolname='clair') \gexec
SELECT format('CREATE DATABASE %I OWNER clair', name) FROM unnest(ARRAY['indexer','matcher','notifier']) AS name
 WHERE NOT EXISTS (SELECT FROM pg_database WHERE datname=name) \gexec
SQL
pg_ctl -w -m fast stop >/dev/null
trap - EXIT
printf 'local indexer,matcher,notifier clair peer map=sidecar\n' > "$PGDATA/pg_hba.conf"
printf 'sidecar postgres clair\n' > "$PGDATA/pg_ident.conf"
# Only the disposable, digest-locked Python marker lab has no RHEL data.
# The normal service never uses test repository mappings.
lab=""
if [ "${KRINO_MARKER_LAB:-}" = 1 ]; then
    printf '%s\n' '{"data":{}}' > "$socket/test-map.json"
    lab='  airgap: true
  scanner:
    repo:
      rhel-repository-scanner:
        repo2cpe_mapping_file: /config/test-map.json
    package:
      rhel_containerscanner:
        name2repos_mapping_file: /config/test-map.json'
fi
cat > "$socket/config.new" <<CONFIG
log_level: warn
http_listen_addr: "127.0.0.1:6060"
introspection_addr: "127.0.0.1:8089"
auth:
  psk:
    key: "$(head -c 32 /dev/urandom | base64)"
    iss: [krino-local]
indexer:
  connstring: "host=/config user=clair dbname=indexer"
  layer_scan_concurrency: 1
$lab
  migrations: true
matcher:
  connstring: "host=/config user=clair dbname=matcher"
  migrations: true
  disable_updaters: true
notifier:
  connstring: "host=/config user=clair dbname=notifier"
  migrations: true
CONFIG
mv "$socket/config.new" "$socket/config.yaml"
exec postgres -c listen_addresses='' -k "$socket" -c unix_socket_permissions=0700 -c shared_buffers=32MB
