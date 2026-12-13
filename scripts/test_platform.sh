#!/usr/bin/env bash
# Run as an unprivileged user. Peer socket and a TLS-only loopback login.
set -euo pipefail
umask 077
if ! command -v initdb >/dev/null; then
  export PATH="$(pg_config --bindir):$PATH"
fi
tmp=$(mktemp -d /tmp/krino-pg.XXXXXXXX)
trap 'if [[ -e "$tmp/data/postmaster.pid" ]]; then pg_ctl -D "$tmp/data" -m immediate -w stop >/dev/null; fi; rm -rf -- "$tmp"' EXIT
mkdir "$tmp/socket"
initdb -D "$tmp/data" --no-locale -E UTF8 --auth-local=peer --auth-host=reject --username=bootstrap >/dev/null
printf 'local all all peer map=lab\n' > "$tmp/data/pg_hba.conf"
for role in bootstrap migration app_a read_a work_a work_b app_b work_c review_a review_b; do
  printf 'lab %s %s\n' "$(id -un)" "$role" >> "$tmp/data/pg_ident.conf"
done
port=$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1])')
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 1 \
  -subj /CN=localhost -addext subjectAltName=IP:127.0.0.1 \
  -keyout "$tmp/server.key" -out "$tmp/server.pem" 2>"$tmp/cert.log"
printf 'hostssl platform read_a 127.0.0.1/32 scram-sha-256\n' >> "$tmp/data/pg_hba.conf"
cat >> "$tmp/data/postgresql.conf" <<CONF
listen_addresses = '127.0.0.1'
port = $port
ssl = on
ssl_cert_file = '$tmp/server.pem'
ssl_key_file = '$tmp/server.key'
ssl_min_protocol_version = 'TLSv1.2'
password_encryption = 'scram-sha-256'
unix_socket_directories = '$tmp/socket'
unix_socket_permissions = 0700
shared_buffers = '16MB'
max_connections = 24
log_statement = 'none'
log_min_error_statement = 'panic'
CONF
pg_ctl -D "$tmp/data" -w -l "$tmp/server.log" start >/dev/null || { tail -10 "$tmp/server.log"; exit 1; }
export PGHOST="$tmp/socket" PGPORT="$port" PGUSER=bootstrap PGDATABASE=postgres
openssl rand -hex 32 >"$tmp/password"
LAB_SECRET="$(cat "$tmp/password")" psql -Xq -v ON_ERROR_STOP=1 <<'SQL'
CREATE ROLE migration LOGIN;
CREATE ROLE review_a LOGIN;
CREATE ROLE review_b LOGIN;
CREATE ROLE app_a LOGIN;
\getenv lab_secret LAB_SECRET
CREATE ROLE read_a LOGIN PASSWORD :'lab_secret';
CREATE ROLE work_a LOGIN;
CREATE ROLE work_b LOGIN;
CREATE ROLE app_b LOGIN;
CREATE ROLE work_c LOGIN;
CREATE DATABASE platform OWNER migration;
CREATE DATABASE recovered OWNER migration;
SQL
export KRINO_TEST_SOCKET="$PGHOST"
go test -count=1 -race ./internal/platform -run '^TestPostgres' -v
# Exercise separate CLI processes, validated historical reads and disaster recovery.
CGO_ENABLED=0 go build -trimpath -mod=readonly -o "$tmp/platform" ./cmd/krino-platform
for user in app_a read_a work_a migration review_a review_b; do
  printf '{"host":"%s","database":"platform","user":"%s","port":%d}\n' "$PGHOST" "$user" "$port" >"$tmp/$user"
done
for pair in review_a:blue review_b:green; do
  "$tmp/platform" enroll --config "$tmp/migration" --login "${pair%:*}" --tenant "${pair#*:}" --role console
done
printf '{"host":"127.0.0.1","database":"platform","port":%d,"user":"read_a","ca":"%s/server.pem","password_file":"%s/password"}\n' \
  "$port" "$tmp" "$tmp" > "$tmp/tcp"
"$tmp/platform" ready --config "$tmp/tcp"
sed 's/127.0.0.1/localhost/' "$tmp/tcp" > "$tmp/mismatch"
if "$tmp/platform" ready --config "$tmp/mismatch" 2>"$tmp/error"; then exit 1; fi
openssl rand -hex 32 >"$tmp/incorrect"
sed 's|/password"|/incorrect"|' "$tmp/tcp" > "$tmp/bad"
if "$tmp/platform" ready --config "$tmp/bad" 2>"$tmp/error"; then exit 1; fi
echo "Verified TLS and SCRAM, rejected mismatched SAN and incorrect password"
cp testdata/results.json "$tmp/results"
chmod 600 "$tmp/results"
rev=$(sha256sum "$tmp/results" | cut -d' ' -f1)
"$tmp/platform" submit --config "$tmp/app_a" --input "$tmp/results" --format results --revision "$rev" >"$tmp/receipt"
id=$(python3 -c 'import json,sys; print(json.load(sys.stdin)["job"])' <"$tmp/receipt")
case "${1:-local}" in
  docker) scripts/test_platform_container.sh "$PGHOST" "$port" ;;
  local) "$tmp/platform" worker --config "$tmp/work_a" --cpu 500 --memory 256 --once ;;
  *) exit 2 ;;
esac
"$tmp/platform" snapshot --config "$tmp/read_a" --job "$id" >"$tmp/snapshot"
"$tmp/platform" report --config "$tmp/read_a" --job "$id" --format dashboard >"$tmp/dashboard"
grep -q 'Demo checkout' "$tmp/dashboard"
export KRINO_TEST_JOB="$id" KRINO_TEST_CONFIG_DIR="$tmp"
go test -count=1 -race ./internal/console -run '^TestDatabaseConsole$' -v
scripts/test_renewal.sh "$tmp"
"$tmp/platform" audit --config "$tmp/app_a" >"$tmp/log"
pg_dump -Fc --file "$tmp/backup" platform
pg_restore --exit-on-error --single-transaction -d recovered "$tmp/backup"
for user in read_a app_a review_a; do
  sed 's/"database":"platform"/"database":"recovered"/' "$tmp/$user" >"$tmp/recovered-$user"
done
"$tmp/platform" snapshot --config "$tmp/recovered-read_a" --job "$id" | cmp "$tmp/snapshot" -
"$tmp/platform" audit --config "$tmp/recovered-app_a" | cmp "$tmp/log" -
go test -count=1 -race ./internal/console -run '^TestRestoredReviews$' -v
echo "PostgreSQL assessment, dashboard and isolated restore verified"
"$tmp/platform" streams --config "$tmp/recovered-read_a" | cmp "$tmp/schedules" -
"$tmp/platform" current --config "$tmp/recovered-read_a" --stream payments --policy "$tmp/scope" --key "$tmp/producer.pem" >"$tmp/rechecked"
grep -q '"snapshot_authentication"' "$tmp/rechecked"
echo "Reverified signed assessment after restore"
