#!/bin/sh
# Only the database and its one-shot local worker share this private socket.
set -eu
umask 077
base=${PGDATA:?}
export PGDATA="$base/cluster" PGHOST=/tmp/peer PGDATABASE=platform
mkdir -p -m 700 "$PGHOST"
if [ ! -f "$PGDATA/PG_VERSION" ]; then
    initdb --no-locale -E UTF8 --auth-local=peer --auth-host=reject --username=bootstrap >/dev/null
    printf 'local all all peer map=evaluation\n' >"$PGDATA/pg_hba.conf"
    for role in bootstrap migration manager worker reader; do
        printf 'evaluation %s %s\n' "$(id -un)" "$role" >>"$PGDATA/pg_ident.conf"
    done
    cat >>"$PGDATA/postgresql.conf" <<CONF
listen_addresses = ''
unix_socket_directories = '/tmp/peer'
unix_socket_permissions = 0700
shared_buffers = '16MB'
max_connections = 20
log_min_error_statement = 'panic'
CONF
fi
pg_ctl -w -l /tmp/bootstrap.log start >/dev/null || { echo 'Database startup failed. Check available memory and volume permissions.' >&2; exit 1; }
trap 'pg_ctl -w -m fast stop >/dev/null' EXIT
for role in migration manager worker reader; do
    printf '{"host":"%s","database":"platform","user":"%s","port":5432}\n' "$PGHOST" "$role" >"/tmp/$role"
done
if [ ! -f "$base/enrolled" ]; then
    psql -Xq -v ON_ERROR_STOP=1 -U bootstrap -d postgres <<'SQL'
SELECT format('CREATE ROLE %I LOGIN', name) FROM unnest(ARRAY['migration','manager','worker','reader']) AS name
 WHERE NOT EXISTS (SELECT FROM pg_roles WHERE rolname=name) \gexec
SELECT 'CREATE DATABASE platform OWNER migration' WHERE NOT EXISTS (SELECT FROM pg_database WHERE datname='platform') \gexec
SQL
fi
krino-platform migrate --config /tmp/migration
if [ ! -f "$base/enrolled" ]; then
    for role in manager worker reader; do
        if ! krino-platform ready --config "/tmp/$role" >/dev/null 2>&1; then
            krino-platform enroll --config /tmp/migration --login "$role" --tenant evaluation --role "$role"
        fi
    done
    touch "$base/enrolled"
fi
# Existing evaluation volumes receive a separate tenant. The bootstrap
# socket and privileged peer mapping are never shared with the processor.
if [ ! -f "$base/local-enrolled" ]; then
    psql -Xq -v ON_ERROR_STOP=1 -U bootstrap -d postgres <<'SQL'
SELECT format('CREATE ROLE %I LOGIN', name) FROM unnest(ARRAY['local_manager','local_processor','local_reviews']) AS name
 WHERE NOT EXISTS (SELECT FROM pg_roles WHERE rolname=name) \gexec
SQL
    for pair in manager:manager processor:worker reviews:console; do
        login="local_${pair%:*}"
        enrolled=$(psql -XAtq -v ON_ERROR_STOP=1 -U bootstrap -d platform -c "SELECT count(*) FROM krino.members WHERE login='$login' AND tenant='local' AND kind='${pair#*:}'")
        if [ "$enrolled" != 1 ]; then
            krino-platform enroll --config /tmp/migration --login "$login" --tenant local --role "${pair#*:}"
        fi
    done
    touch "$base/local-enrolled"
fi
cp /opt/sample.json /tmp/source
chmod 600 /tmp/source
revision=$(sha256sum /tmp/source | cut -d' ' -f1)
if [ ! -s "$base/$revision" ]; then
    krino-platform submit --config /tmp/manager --input /tmp/source --revision "$revision" >/tmp/job
    job=$(sed -n 's/.*"job": *"\([0-9a-f-]*\)".*/\1/p' /tmp/job)
    test -n "$job"
    krino-platform worker --config /tmp/worker --cpu 500 --memory 256 --once
    krino-platform snapshot --config /tmp/reader --job "$job" > /tmp/validated
    cmp /tmp/source /tmp/validated
    printf '%s\n' "$job" >"$base/new-job"
    mv "$base/new-job" "$base/$revision"
fi
krino-platform snapshot --config /tmp/reader --job "$(cat "$base/$revision")" >/exchange/next
cmp /tmp/source /exchange/next
mv /exchange/next /exchange/sample.json
pg_ctl -w -m fast stop >/dev/null
trap - EXIT
# Runtime socket accepts only scoped local evaluation roles. The processor
# mounts it read-only. The web service never receives this volume.
mkdir -p /peer/private
chmod 700 /peer/private
printf 'local platform local_manager,local_processor,local_reviews peer map=workspace\n' >/tmp/runtime.hba
: >/tmp/runtime.ident
for role in manager processor reviews; do
    printf 'workspace %s local_%s\n' "$(id -un)" "$role" >>/tmp/runtime.ident
    printf '{"host":"/peer/private","database":"platform","user":"local_%s","port":5432}\n' "$role" >"/peer/$role"
done
touch /tmp/initialized
exec postgres -c unix_socket_directories=/peer/private -c hba_file=/tmp/runtime.hba -c ident_file=/tmp/runtime.ident
