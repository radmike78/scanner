#!/usr/bin/env bash
# Local, disposable PostgreSQL. Never restore an operator-provided file.
set -euo pipefail
umask 077
[[ $EUID -ne 0 && $# == 0 ]]
[[ $(id -un) =~ ^[a-z_][a-zA-Z0-9_-]*$ ]]
[[ ${TMPDIR:-/tmp} =~ ^/[a-zA-Z0-9_./-]+$ ]]
for var in "${!PG@}"; do unset "$var"; done
tmp=$(mktemp -d "${TMPDIR:-/tmp}/krino-stage.XXXXXXXX")
cleanup() {
  if [[ -e "$tmp/db/postmaster.pid" ]]; then
    pg_ctl -D "$tmp/db" -m immediate -w stop >/dev/null || return 1
  fi
  rm -rf -- "$tmp"
}
trap cleanup EXIT
mkdir "$tmp"/{peer,media,trust,offline}
export PGHOST="$tmp/peer" PGUSER=bootstrap PGDATABASE=postgres PGPORT=5432
[[ ${#PGHOST} -lt 80 && "$PGHOST" == /* ]]
go build -mod=readonly -o "$tmp/platform" ./cmd/krino-platform
go build -mod=readonly -o "$tmp/stage" ./cmd/krino-recovery-stage
initdb -D "$tmp/db" --no-locale -E UTF8 --auth-local=peer --auth-host=reject --username=bootstrap >/dev/null
printf 'local all all peer map=exercise\n' >"$tmp/db/pg_hba.conf"
for role in bootstrap migration manager worker reader local_manager local_processor local_reader; do
  printf 'exercise %s %s\n' "$(id -un)" "$role" >> "$tmp/db/pg_ident.conf"
  for db in platform recovered; do
    printf '{"host":"%s","database":"%s","user":"%s","port":5432}\n' "$PGHOST" "$db" "$role" > "$tmp/$db-$role"
  done
done
cat >>"$tmp/db/postgresql.conf" <<CONF
listen_addresses = ''
unix_socket_directories = '$PGHOST'
unix_socket_permissions = 0700
shared_buffers = '16MB'
max_connections = 12
CONF
pg_ctl -D "$tmp/db" -w -l "$tmp/database.log" start >/dev/null
psql -Xq -v ON_ERROR_STOP=1 <<'SQL'
SHOW server_version;
CREATE ROLE migration LOGIN;
CREATE ROLE manager LOGIN;
CREATE ROLE worker LOGIN;
CREATE ROLE reader LOGIN;
CREATE ROLE local_manager LOGIN;
CREATE ROLE local_processor LOGIN;
CREATE ROLE local_reader LOGIN;
CREATE DATABASE platform OWNER migration;
CREATE DATABASE recovered OWNER migration;
SQL
"$tmp/platform" migrate --config "$tmp/platform-migration"
for role in manager worker reader; do
  "$tmp/platform" enroll --config "$tmp/platform-migration" --login "$role" --tenant evaluation --role "$role"
done
for pair in manager:manager processor:worker reader:reader; do
  "$tmp/platform" enroll --config "$tmp/platform-migration" --login "local_${pair%:*}" --tenant local --role "${pair#*:}"
done
cp deploy/evaluation/sample.json "$tmp/source"
chmod 600 "$tmp/source"
revision=$(sha256sum "$tmp/source" | cut -d' ' -f1)
"$tmp/platform" submit --config "$tmp/platform-manager" --input "$tmp/source" --revision "$revision" > "$tmp/receipt"
job=$(python3 -IB -c 'import json,sys;print(json.load(sys.stdin)["job"])' < "$tmp/receipt")
"$tmp/platform" worker --config "$tmp/platform-worker" --cpu 500 --memory 256 --once
"$tmp/platform" snapshot --config "$tmp/platform-reader" --job "$job" | cmp "$tmp/source" -
cp testdata/results.json "$tmp/reports"
chmod 600 "$tmp/reports"
local_revision=$(sha256sum "$tmp/reports" | cut -d' ' -f1)
"$tmp/platform" submit --config "$tmp/platform-local_manager" --format results --input "$tmp/reports" --revision "$local_revision" > "$tmp/local_receipt"
local_job=$(python3 -IB -c 'import json,sys;print(json.load(sys.stdin)["job"])' < "$tmp/local_receipt")
"$tmp/platform" worker --config "$tmp/platform-local_processor" --cpu 500 --memory 256 --once
"$tmp/platform" snapshot --config "$tmp/platform-local_reader" --job "$local_job" > "$tmp/local_snapshot"
test -s "$tmp/local_snapshot"
media="$tmp/media"
"$tmp/platform" audit-backup --config "$tmp/platform-manager" --output "$media/audit.log" --initial > "$media/checkpoint.json"
pg_dump -Fc --file "$media/database.dump" platform
"$tmp/platform" recovery-manifest --tenant evaluation --audit "$media/audit.log" --checkpoint "$media/checkpoint.json" \
  --dump "$media/database.dump" > "$media/manifest.json"
openssl genpkey -algorithm ED25519 -out "$tmp/test-only"
key="$tmp/trust/public.pem"
openssl pkey -in "$tmp/test-only" -pubout -out "$key"
openssl pkeyutl -sign -inkey "$tmp/test-only" -rawin -in "$media/manifest.json" -out "$media/manifest.sig"
pin=$(sha256sum "$media/manifest.json" | cut -d' ' -f1)
stage=("$tmp/stage" --tenant evaluation --key "$key" --input "$media" --destination "$tmp/offline" --max-mib 16)
if "${stage[@]}" --approved-sha256 "$revision"; then exit 1; fi
"${stage[@]}" --approved-sha256 "$pin"
if "${stage[@]}" --approved-sha256 "$pin"; then exit 1; fi
copy="$tmp/offline/$pin/set"
cmp "$media/database.dump" "$copy/database.dump"
"$tmp/platform" verify-recovery --tenant evaluation --audit "$copy/audit.log" --checkpoint "$copy/checkpoint.json" \
  --dump "$copy/database.dump" --manifest "$copy/manifest.json" --signature "$copy/manifest.sig" --key "$key" --approved-sha256 "$pin"
# This is exclusively the dump created from this script's own synthetic fixture.
pg_restore --exit-on-error --single-transaction -d recovered "$copy/database.dump"
"$tmp/platform" snapshot --config "$tmp/recovered-reader" --job "$job" | cmp "$tmp/source" -
"$tmp/platform" snapshot --config "$tmp/recovered-local_reader" --job "$local_job" | cmp "$tmp/local_snapshot" -
if "$tmp/platform" snapshot --config "$tmp/recovered-local_reader" --job "$job" > "$tmp/denied" 2>/dev/null; then exit 1; fi
test ! -s "$tmp/denied"
if "$tmp/platform" snapshot --config "$tmp/recovered-reader" --job "$local_job" > "$tmp/denied" 2>/dev/null; then exit 1; fi
test ! -s "$tmp/denied"
echo "Restored two tenant snapshots byte for byte. Cross-tenant reads denied both ways."
"$tmp/platform" audit-backup --config "$tmp/recovered-manager" --output "$tmp/restored.log" --prior "$copy/checkpoint.json" > "$tmp/restored.json"
cmp "$copy/audit.log" "$tmp/restored.log"
cmp "$copy/checkpoint.json" "$tmp/restored.json"
wc -c < "$copy/database.dump"
echo "Dump bytes above. Stored evaluation sample, tenant audit and retained checkpoint matched after isolated restore. Wrong register pin and duplicate staging rejected."
