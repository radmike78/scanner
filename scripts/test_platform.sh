#!/usr/bin/env bash
# Run as an unprivileged user. The temporary server has no TCP listener.
set -euo pipefail
umask 077
if ! command -v initdb >/dev/null; then
  export PATH="$(pg_config --bindir):$PATH"
fi
tmp=$(mktemp -d /tmp/krino-pg.XXXXXXXX)
trap 'if [[ -e "$tmp/data/postmaster.pid" ]]; then pg_ctl -D "$tmp/data" -m immediate -w stop >/dev/null; fi; rm -rf -- "$tmp"' EXIT
initdb -D "$tmp/data" --no-locale -E UTF8 --auth-local=peer --auth-host=reject --username=bootstrap >/dev/null
printf 'local all all peer map=lab\n' > "$tmp/data/pg_hba.conf"
for role in bootstrap migration app_a read_a work_a work_b app_b work_c; do
  printf 'lab %s %s\n' "$(id -un)" "$role" >> "$tmp/data/pg_ident.conf"
done
cat >> "$tmp/data/postgresql.conf" <<CONF
listen_addresses = ''
unix_socket_directories = '$tmp'
unix_socket_permissions = 0700
shared_buffers = '16MB'
max_connections = 24
log_statement = 'none'
log_min_error_statement = 'panic'
CONF
pg_ctl -D "$tmp/data" -w -l "$tmp/server.log" start >/dev/null || { tail -10 "$tmp/server.log"; exit 1; }
export PGHOST="$tmp" PGPORT=5432 PGUSER=bootstrap PGDATABASE=postgres
psql -Xq -v ON_ERROR_STOP=1 <<'SQL'
CREATE ROLE migration LOGIN;
CREATE ROLE app_a LOGIN;
CREATE ROLE read_a LOGIN;
CREATE ROLE work_a LOGIN;
CREATE ROLE work_b LOGIN;
CREATE ROLE app_b LOGIN;
CREATE ROLE work_c LOGIN;
CREATE DATABASE platform OWNER migration;
CREATE DATABASE recovered OWNER migration;
SQL
export KRINO_TEST_SOCKET="$tmp"
go test -count=1 -race ./internal/platform -run '^TestPostgres' -v
# Exercise separate CLI processes, validated historical reads and disaster recovery.
CGO_ENABLED=0 go build -trimpath -mod=readonly -o "$tmp/platform" ./cmd/krino-platform
for user in app_a read_a work_a; do
  printf '{"host":"%s","database":"platform","user":"%s","port":5432}\n' "$tmp" "$user" >"$tmp/$user"
done
cp testdata/results.json "$tmp/results"
chmod 600 "$tmp/results"
rev=$(sha256sum "$tmp/results" | cut -d' ' -f1)
"$tmp/platform" submit --config "$tmp/app_a" --input "$tmp/results" --format results --revision "$rev" >"$tmp/receipt"
id=$(python3 -c 'import json,sys; print(json.load(sys.stdin)["job"])' <"$tmp/receipt")
"$tmp/platform" worker --config "$tmp/work_a" --cpu 500 --memory 256 --once
"$tmp/platform" snapshot --config "$tmp/read_a" --job "$id" >"$tmp/snapshot"
"$tmp/platform" report --config "$tmp/read_a" --job "$id" --format dashboard >"$tmp/dashboard"
grep -q 'Demo checkout' "$tmp/dashboard"
"$tmp/platform" audit --config "$tmp/app_a" >"$tmp/log"
pg_dump -Fc --file "$tmp/backup" platform
pg_restore --exit-on-error --single-transaction -d recovered "$tmp/backup"
for user in read_a app_a; do
  sed 's/"database":"platform"/"database":"recovered"/' "$tmp/$user" >"$tmp/recovered-$user"
done
"$tmp/platform" snapshot --config "$tmp/recovered-read_a" --job "$id" | cmp "$tmp/snapshot" -
"$tmp/platform" audit --config "$tmp/recovered-app_a" | cmp "$tmp/log" -
echo "PostgreSQL assessment, dashboard and isolated restore verified"
