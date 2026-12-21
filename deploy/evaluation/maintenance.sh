#!/bin/sh
# Invoked only by the operator's isolated PostgreSQL 17 maintenance process.
set -eu
umask 077
base="${PGDATA:?}"
scratch=$(mktemp -d)
export PGDATA="$base/cluster" PGHOST="$scratch/peer" PGUSER=bootstrap PGDATABASE=platform
mkdir "$PGHOST"
cd "$scratch"
mode=$1
cleanup() {
    if test -f "$PGDATA/postmaster.pid"; then
        pg_ctl -D "$PGDATA" -m fast -w stop >/dev/null
    fi
}
stage=31
finish() {
    status=$?
    trap - EXIT
    if test "$status" != 0; then status=$stage; fi
    if test "$started" = yes; then cleanup || status=40; fi
    exit "$status"
}
started=no
trap finish EXIT
case "$mode" in
    backup)
        test "$(cat "$PGDATA/PG_VERSION")" = 17
        test -f "$base/enrolled"
        test -f "$base/local-enrolled"
        test ! -e "$PGDATA/postmaster.pid"
        ;;
    rehearse|restore)
        # Input is always a bounded tar created in trusted host scratch.
        tar xf -
        cat >/dev/null
        exec </dev/null
        stage=32
        krino-platform verify-recovery --dump "$scratch/database.dump" --tenant evaluation \
          --audit "$scratch/audit.log" --checkpoint "$scratch/checkpoint.json" \
          --manifest "$scratch/manifest.json" --signature "$scratch/manifest.sig" \
          --key "$scratch/trusted.pem" --approved-sha256 "$2" >/dev/null
        if test "${3:-}" = rotate; then
            krino-platform verify-recovery --dump "$scratch/database.dump" --tenant evaluation \
              --audit "$scratch/audit.log" --checkpoint "$scratch/checkpoint.json" \
              --manifest "$scratch/manifest.json" --signature "$scratch/rotation.sig" \
              --key "$scratch/next.pem" --approved-sha256 "$2" >/dev/null
        fi
        stage=33
        # Rootless runtimes differ in support for explicit uid/gid tmpfs
        # options. Create an owner-only directory inside the empty mount.
        test ! -e "$base/cluster"
        if test "$mode" = restore; then
            test -z "$(ls -A "$base")"
            private=$base
        else
            private=$(mktemp -d "$base/restore.XXXXXXXX")
        fi
        export PGDATA="$private/cluster"
        test ! -e "$PGDATA"
        initdb --no-locale -E UTF8 --auth-local=peer --auth-host=reject --username=bootstrap >/dev/null
        ;;
    *) exit 1 ;;
esac
printf 'local all all peer map=maintenance\n' >access
for role in bootstrap migration manager worker reader local_manager local_processor local_reviews; do
    printf 'maintenance %s %s\n' "$(id -un)" "$role" >>ident
    printf '{"host":"%s","database":"platform","user":"%s","port":5432}\n' "$PGHOST" "$role" >"$role"
done
stage=34
pg_ctl -w -l "$scratch/startup.log" -o "-c listen_addresses='' -c unix_socket_directories=$PGHOST -c unix_socket_permissions=0700 -c hba_file=$scratch/access -c ident_file=$scratch/ident -c max_connections=20 -c shared_buffers=16MB" start >/dev/null
started=yes
if test "$mode" = backup; then
    tenants=$(psql -XAtq -v ON_ERROR_STOP=1 -c 'SELECT DISTINCT tenant FROM krino.members ORDER BY 1')
    test "$tenants" = "$(printf 'evaluation\nlocal')"
    pending=$(psql -XAtq -v ON_ERROR_STOP=1 -c "SELECT count(*) FROM krino.jobs WHERE state IN ('queued','running')")
    test "$pending" = 0
    krino-platform audit-backup --config "$scratch/manager" --output "$scratch/audit.log" --initial > checkpoint.json
    pg_dump -Fc --file database.dump platform
    krino-platform recovery-manifest --tenant evaluation --audit "$scratch/audit.log" --checkpoint "$scratch/checkpoint.json" \
        --dump "$scratch/database.dump" >manifest.json
    tar cf - database.dump audit.log checkpoint.json manifest.json
else
    stage=35
    psql -Xq -v ON_ERROR_STOP=1 -d postgres <<'SQL'
CREATE ROLE migration LOGIN;
CREATE ROLE manager LOGIN;
CREATE ROLE worker LOGIN;
CREATE ROLE reader LOGIN;
CREATE ROLE local_manager LOGIN;
CREATE ROLE local_processor LOGIN;
CREATE ROLE local_reviews LOGIN;
CREATE DATABASE platform OWNER migration;
SQL
    stage=36
    pg_restore --exit-on-error --single-transaction -d platform database.dump
    stage=37
    krino-platform migrate --config "$scratch/migration" >/dev/null
    schema=$(psql -XAtq -v ON_ERROR_STOP=1 -c 'SELECT max(v) FROM krino.migrations')
    printf 'Restored schema %s\n' "$schema"
    stage=38
    for role in manager worker reader local_manager local_processor local_reviews; do
        krino-platform ready --config "$scratch/$role" >/dev/null
    done
    stage=39
    krino-platform audit-backup --config "$scratch/manager" --output "$scratch/replayed.log" \
        --prior "$scratch/checkpoint.json" >replayed.json
    cmp audit.log replayed.log
    cmp checkpoint.json replayed.json
    if test "$mode" = restore; then
        stage=41
        tenants=$(psql -XAtq -v ON_ERROR_STOP=1 -c 'SELECT DISTINCT tenant FROM krino.members ORDER BY 1')
        test "$tenants" = "$(printf 'evaluation\nlocal')"
        pending=$(psql -XAtq -v ON_ERROR_STOP=1 -c "SELECT count(*) FROM krino.jobs WHERE state IN ('queued','running')")
        test "$pending" = 0
        scans=$(psql -XAtq -v ON_ERROR_STOP=1 -c "SELECT count(*) FROM krino.scan_work WHERE state IN ('queued','running')")
        test "$scans" = 0
        if test "$schema" -ge 12; then
            rules=$(psql -XAtq -v ON_ERROR_STOP=1 -c "SELECT count(*) FROM krino.scan_rules WHERE state='scheduled' AND deadline>clock_timestamp()")
            test "$rules" = 0
        fi
        cleanup
        started=no
        # Match database.sh bootstrap. Runtime uses its own scoped map.
        printf 'local all all peer map=evaluation\n' >"$PGDATA/pg_hba.conf"
        : >"$PGDATA/pg_ident.conf"
        for role in bootstrap migration manager worker reader; do
            printf 'evaluation %s %s\n' "$(id -un)" "$role" >>"$PGDATA/pg_ident.conf"
        done
        cat >>"$PGDATA/postgresql.conf" <<'CONF'
listen_addresses = ''
unix_socket_directories = '/tmp/peer'
unix_socket_permissions = 0700
shared_buffers = '16MB'
max_connections = 20
log_min_error_statement = 'panic'
CONF
        touch "$base/enrolled" "$base/local-enrolled"
    fi
    echo 'Migration, six scoped logins and evaluation audit replay passed in the isolated copy.'
fi
