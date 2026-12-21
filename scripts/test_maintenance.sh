#!/usr/bin/env bash
# Self-generated disposable PostgreSQL 17 and keys only.
set -euo pipefail
umask 077
[[ $EUID -ne 0 && $(id -un) =~ ^[a-z_][a-zA-Z0-9_-]*$ ]]
if [[ $# != 0 ]]; then
    [[ $# == 2 && $1 == --from-revision && $2 =~ ^[0-9a-f]{40}$ ]]
    export GIT_NO_LAZY_FETCH=1 GOWORK=off GOTOOLCHAIN=local GOPROXY=off
    git merge-base --is-ancestor "$2" HEAD
fi
[[ $(pg_ctl --version) = *17.* ]]
for var in "${!PG@}"; do unset "$var"; done
tmp=$(mktemp -d "${TMPDIR:-/tmp}/krino-records.XXXXXXXX")
[[ $tmp =~ ^/[a-zA-Z0-9_./-]+$ ]]
cleanup() {
    if [[ -e "$tmp/source/cluster/postmaster.pid" ]]; then
        pg_ctl -D "$tmp/source/cluster" -m immediate -w stop >/dev/null || return 1
    fi
    rm -rf -- "$tmp"
}
trap cleanup EXIT
export PATH="$tmp:$PATH" TMPDIR="$tmp"
go build -mod=readonly -o "$tmp/krino-platform" ./cmd/krino-platform
target_path=$PATH
if [[ $# == 2 ]]; then
    # A reviewed local ancestor is executable code. Never fetch during the exercise.
    mkdir "$tmp"/{source-tools,source-revision}
    git archive "$2" go.mod go.sum cmd internal pkg deploy/evaluation/sample.json | tar -xf - -C "$tmp/source-revision"
    (cd "$tmp/source-revision" && go build -mod=readonly -o "$tmp/source-tools/krino-platform" ./cmd/krino-platform)
    export PATH="$tmp/source-tools:$PATH"
    cp "$tmp/source-revision/deploy/evaluation/sample.json" "$tmp/sample"
else
    cp deploy/evaluation/sample.json "$tmp/sample"
fi
mkdir "$tmp"/{source,copy,wrong,peer,trust}
export PGHOST="$tmp/peer" PGUSER=bootstrap PGDATABASE=platform PGDATA="$tmp/source/cluster"
initdb -E UTF8 --no-locale --username=bootstrap --auth-local=peer --auth-host=reject >/dev/null
echo 'local all all peer map=test' >"$PGDATA/pg_hba.conf"
for role in bootstrap migration manager worker reader local_manager local_processor local_reviews; do
    printf 'test %s %s\n' "$(id -un)" "$role" >>"$PGDATA/pg_ident.conf"
    printf '{"host":"%s","database":"platform","user":"%s","port":5432}\n' "$PGHOST" "$role" >"$tmp/$role"
done
pg_ctl -w -l "$tmp/setup.log" -o "-c listen_addresses='' -c unix_socket_directories=$PGHOST -c unix_socket_permissions=0700 -c shared_buffers=16MB" start >/dev/null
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
krino-platform migrate --config "$tmp/migration"
for role in manager reader worker; do
    krino-platform enroll --config "$tmp/migration" --login "$role" --tenant evaluation --role "$role"
done
for pair in manager:manager processor:worker reviews:console; do
    krino-platform enroll --config "$tmp/migration" --login "local_${pair%:*}" --tenant local --role "${pair#*:}"
done
printf 'Original schema %s\n' "$(psql -XAtq -v ON_ERROR_STOP=1 -c 'SELECT max(v) FROM krino.migrations')"
krino-platform submit --config "$tmp/manager" --input "$tmp/sample" --revision "$(sha256sum "$tmp/sample" | cut -d' ' -f1)" >/dev/null
krino-platform worker --config "$tmp/worker" --cpu 500 --memory 256 --once
pg_ctl -w -m fast stop >/dev/null
touch "$tmp/source/"{enrolled,local-enrolled}
script=deploy/evaluation/maintenance.sh
PGDATA="$tmp/source" sh "$script" backup >"$tmp/output.tar"
python3 -IB - "$tmp" <<'PYTEST'
import sys
from pathlib import Path
sys.path.insert(0, str(Path("deploy/evaluation").resolve()))
import maintenance
root = Path(sys.argv[1])
with (root/"output.tar").open("rb") as tape:
    tape.seek(0,2)
    maintenance.unpack(tape, root/"media", "a"*40, "b"*64)
PYTEST
openssl genpkey -algorithm ED25519 -out "$tmp/test-key"
openssl pkey -in "$tmp/test-key" -pubout -out "$tmp/trust/key.pem"
openssl pkeyutl -sign -inkey "$tmp/test-key" -rawin -in "$tmp/media/manifest.json" -out "$tmp/media/manifest.sig"
openssl genpkey -algorithm ED25519 -out "$tmp/next-key"
openssl pkey -in "$tmp/next-key" -pubout -out "$tmp/trust/next.pem"
openssl pkeyutl -sign -inkey "$tmp/next-key" -rawin -in "$tmp/media/manifest.json" -out "$tmp/media/rotation.sig"
pin=$(sha256sum "$tmp/media/manifest.json" | cut -d' ' -f1)
python3 -IB - "$tmp" "$pin" <<'PYTEST'
import sys
from pathlib import Path
sys.path.insert(0, str(Path("deploy/evaluation").resolve()))
import maintenance
root = Path(sys.argv[1])
with (root/"input.tar").open("xb") as tape:
    maintenance.inputs(tape, root/"media", root/"trust"/"key.pem",sys.argv[2])
import hashlib, io
trusted = root/"trust/key.pem"
new = root/"trust/next.pem"
def fingerprint(path):
    return hashlib.sha256(maintenance.rotation_key(path.read_bytes())).hexdigest()
for key, digest in ((trusted, fingerprint(trusted)), (new, "0"*64)):
    try:
        maintenance.inputs(io.BytesIO(), root/"media", trusted, sys.argv[2], key, digest)
    except RuntimeError:
        continue
    raise AssertionError("Wrong or reused rotation key accepted")
for name in ("dual.tar", "wrong.tar"):
    with (root/name).open("xb") as tape:
        maintenance.inputs(tape, root/"media", trusted, sys.argv[2], new, fingerprint(new))
    (root/"media/rotation.sig").write_bytes((root/"media/manifest.sig").read_bytes())
PYTEST
if [[ $# == 2 ]]; then
    mkdir "$tmp/prior-copy"
    PGDATA="$tmp/prior-copy" sh "$script" rehearse "$pin" <"$tmp/input.tar"
    export PATH="$target_path"
fi
if PGDATA="$tmp/wrong" sh "$script" rehearse "$(printf '%064d' 0)" <"$tmp/input.tar"; then exit 1; fi
if PGDATA="$tmp/wrong" sh "$script" rehearse "$pin" rotate <"$tmp/wrong.tar"; then exit 1; fi
test ! -e "$tmp/wrong/cluster"
test -z "$(ls -A "$tmp/wrong")"
chmod 1777 "$tmp/copy"
PGDATA="$tmp/copy" sh "$script" rehearse "$pin" rotate <"$tmp/dual.tar"
test "$(stat -c %a "$tmp"/copy/restore.????????)" = 700
# A failed candidate must never initialize or modify the fallback volume.
mkdir "$tmp"/{candidate,fallback}
if PGDATA="$tmp/candidate" sh "$script" restore "$pin" rotate <"$tmp/wrong.tar"; then exit 1; fi
test -z "$(ls -A "$tmp/candidate")"
PGDATA="$tmp/candidate" sh "$script" restore "$pin" rotate <"$tmp/dual.tar"
if PGDATA="$tmp/candidate" sh "$script" restore "$pin" <"$tmp/input.tar"; then exit 1; fi
if [[ $# == 2 ]]; then export PATH="$tmp/source-tools:$PATH"; fi
PGDATA="$tmp/fallback" sh "$script" restore "$pin" <"$tmp/input.tar"
for volume in candidate fallback; do
    export PATH="$target_path"
    if [[ $volume == fallback && $# == 2 ]]; then export PATH="$tmp/source-tools:$PATH"; fi
    test -f "$tmp/$volume/enrolled"
    test -f "$tmp/$volume/local-enrolled"
    test ! -e "$tmp/$volume/cluster/postmaster.pid"
    grep -Fx "listen_addresses = ''" "$tmp/$volume/cluster/postgresql.conf"
    PGDATA="$tmp/$volume" sh "$script" backup >"$tmp/$volume.tar"
    tar -xOf "$tmp/$volume.tar" audit.log | cmp - "$tmp/media/audit.log"
done
echo 'Persistent candidate and fallback copies restarted with matching audit bytes.'
