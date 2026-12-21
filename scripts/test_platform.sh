#!/usr/bin/env bash
# Run as an unprivileged user. Peer socket and a TLS-only loopback login.
set -euo pipefail
umask 077
# Never let ambient libpq routing override this disposable peer socket.
unset PGHOSTADDR PGSERVICE PGSERVICEFILE PGOPTIONS PGPASSWORD PGPASSFILE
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
track_io_timing = on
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
for user in app_a app_b read_a work_a work_b work_c migration review_a review_b; do
  printf '{"host":"%s","database":"platform","user":"%s","port":%d}\n' "$PGHOST" "$user" "$port" >"$tmp/$user"
done
# Tenant managers explicitly approve multi-worker admission. The revision
# returned by the prior queue test is the only one eligible for this edit.
"$tmp/platform" scan-capacity --config "$tmp/app_a" >"$tmp/capacity"
python3 - "$tmp/capacity" >"$tmp/limits" <<'PYTHON'
import json, sys
limits = json.load(open(sys.argv[1]))["limits"]
assert limits["tenant"] == "blue" and limits["workers"] == 1
limits.update(workers=2, slots=5, trivy=2)
print(json.dumps(limits))
PYTHON
for role in read_a work_a app_b; do
  if "$tmp/platform" scan-limits --config "$tmp/$role" --input "$tmp/limits" 2>"$tmp/error"; then exit 1; fi
done
"$tmp/platform" scan-limits --config "$tmp/app_a" --input "$tmp/limits" >"$tmp/applied"
if "$tmp/platform" scan-limits --config "$tmp/app_a" --input "$tmp/limits" 2>"$tmp/error"; then exit 1; fi
"$tmp/platform" scan-capacity --config "$tmp/app_a" | cmp "$tmp/applied" -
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
go test -count=1 -race ./cmd/krino-platform -run ^TestRegistryEventPostgres$ -v
go test -count=1 -race ./internal/console -run '^TestDatabaseConsole$' -v
"$tmp/platform" audit-backup --config "$tmp/app_a" --output "$tmp/first.audit" --initial >"$tmp/first.anchor"
go test -count=1 -race ./pkg/operator -run '^TestOperatorDatabaseHandoff$' -v
scripts/test_renewal.sh "$tmp"
if [[ ${1:-local} == local && ${2:-} == software ]]; then
  scripts/test_software_review.sh "$tmp"
fi
if [[ ${1:-local} == local && ${2:-} == fleet ]]; then
  KRINO_FLEET_LAB=1 go test -count=1 ./internal/platform -run '^TestPrepareFleet$' -v
  python3 -B scripts/measure_fleet.py
  KRINO_FLEET_LAB=1 go test -count=1 -race ./internal/console -run '^TestFleetReviewProgress$' -v
fi
# Force pagination and interleave a foreign tenant in this isolated fixture.
psql -Xq -v ON_ERROR_STOP=1 -d platform <<'SQL'
INSERT INTO krino.audit(tenant,action) SELECT 'blue','fixture' FROM generate_series(1,525);
INSERT INTO krino.audit(tenant,action) VALUES ('green','must_not_export');
SQL
"$tmp/platform" audit-backup --config "$tmp/app_a" --output "$tmp/full.audit" --prior "$tmp/first.anchor" >"$tmp/full.anchor"
test "$(grep -c '"action":"fixture"' "$tmp/full.audit")" = 525
if grep -q must_not_export "$tmp/full.audit"; then exit 1; fi
"$tmp/platform" verify-audit --input "$tmp/full.audit" --checkpoint "$tmp/full.anchor"
if "$tmp/platform" audit-backup --config "$tmp/read_a" --output "$tmp/denied" --initial 2>"$tmp/error"; then exit 1; fi
test ! -e "$tmp/denied"
if "$tmp/platform" audit-backup --config "$tmp/app_a" --output "$tmp/first.audit" --initial 2>"$tmp/error"; then exit 1; fi
"$tmp/platform" verify-audit --input "$tmp/first.audit" --checkpoint "$tmp/first.anchor"
# Exercise a late page even when additional workload audit entries precede the fixture.
awk '/"action":"fixture"/ && ++seen==400 {sub(/"action":"fixture"/, "\"action\":\"changed\"")} {print}' "$tmp/full.audit" >"$tmp/edited"
test "$(grep -c '"action":"changed"' "$tmp/edited")" = 1
if "$tmp/platform" verify-audit --input "$tmp/edited" --checkpoint "$tmp/full.anchor" 2>"$tmp/error"; then exit 1; fi
"$tmp/platform" audit --config "$tmp/app_a" >"$tmp/log"
pg_dump -Fc --file "$tmp/backup" platform
# Independent ephemeral test custodian. Never use the evidence producer key.
openssl genpkey -algorithm ED25519 -out "$tmp/custodian"
openssl pkey -in "$tmp/custodian" -pubout -out "$tmp/custodian.pem"
set_args=(--tenant blue --audit "$tmp/full.audit" --checkpoint "$tmp/full.anchor")
"$tmp/platform" recovery-manifest "${set_args[@]}" --dump "$tmp/backup" >"$tmp/recovery"
openssl pkeyutl -sign -inkey "$tmp/custodian" -rawin -in "$tmp/recovery" -out "$tmp/recovery.sig"
revision=$(sha256sum "$tmp/recovery" | cut -d' ' -f1)
verify=("$tmp/platform" verify-recovery "${set_args[@]}" --manifest "$tmp/recovery" --signature "$tmp/recovery.sig")
cp "$tmp/backup" "$tmp/altered"
printf 'x' >>"$tmp/altered"
if "${verify[@]}" --dump "$tmp/altered" --key "$tmp/custodian.pem" --approved-sha256 "$revision" 2>"$tmp/error"; then exit 1; fi
if "${verify[@]}" --dump "$tmp/backup" --key "$tmp/producer.pem" --approved-sha256 "$revision" 2>"$tmp/error"; then exit 1; fi
if "${verify[@]}" --dump "$tmp/backup" --key "$tmp/custodian.pem" --approved-sha256 "$rev" 2>"$tmp/error"; then exit 1; fi
"${verify[@]}" --dump "$tmp/backup" --key "$tmp/custodian.pem" --approved-sha256 "$revision"
echo "Authenticated recovery set before restore and rejected modified dump, foreign signer and wrong revision"
pg_restore --exit-on-error --single-transaction -d recovered "$tmp/backup"
for user in read_a app_a review_a; do
  sed 's/"database":"platform"/"database":"recovered"/' "$tmp/$user" >"$tmp/recovered-$user"
done
"$tmp/platform" scan-capacity --config "$tmp/recovered-app_a" | cmp "$tmp/applied" -
"$tmp/platform" snapshot --config "$tmp/recovered-read_a" --job "$id" | cmp "$tmp/snapshot" -
"$tmp/platform" audit --config "$tmp/recovered-app_a" | cmp "$tmp/log" -
go test -count=1 -race ./internal/console -run '^TestRestoredReviews$' -v
echo "PostgreSQL assessment, dashboard and isolated restore verified"
"$tmp/platform" streams --config "$tmp/recovered-read_a" | cmp "$tmp/schedules" -
"$tmp/platform" current --config "$tmp/recovered-read_a" --stream payments --policy "$tmp/scope" --key "$tmp/producer.pem" >"$tmp/rechecked"
grep -q '"snapshot_authentication"' "$tmp/rechecked"
echo "Reverified signed assessment after restore"
if [[ ${1:-local} == local && ${2:-} == fleet ]]; then
  python3 -B scripts/measure_fleet.py restore
fi
if [[ ${1:-local} == local && ${2:-} == software ]]; then
  review="$tmp/review"
  job=$(python3 -IB -c 'import json,sys;print(json.load(open(sys.argv[1]))["job"])' "$review/receipt")
  pin=$(openssl pkey -pubin -in "$review/reviewer.pub" -outform DER | sha256sum | cut -d' ' -f1)
  "$tmp/platform" software-status --config "$tmp/recovered-read_a" --job "$job" \
    --key "$review/reviewer.pub" --key-sha256 "$pin" | cmp "$review/latest.json" -
  echo "Restored signed software assessment reproduced byte for byte"
  if [[ -n ${KRINO_SOFTWARE_EVIDENCE_DIR:-} ]]; then
    [[ "$KRINO_SOFTWARE_EVIDENCE_DIR" == /* ]]
    mkdir -m 700 -- "$KRINO_SOFTWARE_EVIDENCE_DIR"
    cp "$review"/{initial.results,context.json,decision.json,decision.sig,reviewer.pub,observations.json,event.json,repeated.json,latest.json,latest.html} "$KRINO_SOFTWARE_EVIDENCE_DIR/"
  fi
fi

"$tmp/platform" audit-backup --config "$tmp/recovered-app_a" --output "$tmp/restored.audit" --prior "$tmp/full.anchor" >"$tmp/restored.anchor"
cmp "$tmp/restored.audit" "$tmp/full.audit"
cmp "$tmp/restored.anchor" "$tmp/full.anchor"
# Alter only the disposable recovery copy as the lab DBA.
psql -Xq -v ON_ERROR_STOP=1 -d recovered <<'SQL'
UPDATE krino.audit SET action='changed' WHERE seq=(SELECT max(seq) FROM krino.audit WHERE tenant='blue');
SQL
if "$tmp/platform" audit-backup --config "$tmp/recovered-app_a" --output "$tmp/rejected" --prior "$tmp/full.anchor" 2>"$tmp/error"; then exit 1; fi
test ! -e "$tmp/rejected"
echo "Verified multi-page audit retention, no overwrite and rejection of modified archives and database rows"
if [[ ${2:-} == benchmark || ${2:-} == sustained ]]; then export KRINO_SCALE_TEST=1; fi
if [[ ${2:-} == sustained ]]; then
  # Only these temporary worker logins on this disposable loopback database.
  export KRINO_TLS_LOAD=1
  for account in work_a work_c; do
    openssl rand -hex 32 > "$tmp/$account.pass"
    LAB_SECRET="$(cat "$tmp/$account.pass")" psql -Xq -v ON_ERROR_STOP=1 -v account="$account" <<'SQL'
\getenv secret LAB_SECRET
ALTER ROLE :"account" PASSWORD :'secret';
SQL
    printf 'hostssl platform %s 127.0.0.1/32 scram-sha-256\n' "$account" >>"$tmp/data/pg_hba.conf"
    printf '{"host":"127.0.0.1","database":"platform","port":%d,"user":"%s","ca":"%s/server.pem","password_file":"%s/%s.pass"}\n' \
      "$port" "$account" "$tmp" "$tmp" "$account" >"$tmp/$account"
  done
  pg_ctl -D "$tmp/data" reload >/dev/null
fi
python3 -B scripts/measure_tenants.py
if [[ ${2:-} == benchmark ]]; then
  python3 -B scripts/measure_queue.py
fi
if [[ ${1:-local} == docker ]]; then
  scripts/test_platform_console.sh "$tmp" "$id" "$port"
fi
