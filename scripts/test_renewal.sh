#!/usr/bin/env bash
# Called from test_platform.sh against an isolated temporary database.
set -euo pipefail
umask 077
tmp=$1
[[ "$tmp" == /tmp/krino-pg.* && "$KRINO_TEST_SOCKET" == "$tmp/socket" ]]
openssl genpkey -algorithm ED25519 -out "$tmp/signing.key"
openssl pkey -in "$tmp/signing.key" -pubout -out "$tmp/producer.pem"
openssl pkey -in "$tmp/signing.key" -pubout -outform DER -out "$tmp/producer.der"
python3 -B - "$tmp" <<'PY'
from pathlib import Path
import datetime, hashlib, json, sys
root = Path(sys.argv[1])
now = datetime.datetime.now(datetime.UTC).replace(microsecond=0)
engine = {"engine":"native", "version":"fixture", "feed":"fixture"}
asset = {"id":"api","kind":"container","application":"payments"}
source = {"schema":"krino.snapshot/v1","captured_at":now.isoformat(),
          "assets":[dict(asset, expected=["native"], runs=[dict(engine, status="complete", observations=[])])]}
policy = {"schema":"krino.coverage/v1", "valid_from":(now-datetime.timedelta(minutes=1)).isoformat(),
          "expires_at":(now+datetime.timedelta(hours=1)).isoformat(), "max_age_seconds":600,
          "producer_key_sha256":hashlib.sha256((root/"producer.der").read_bytes()).hexdigest(),
          "assets":[dict(asset, engines=[engine])]}
(root/"scope").write_text(json.dumps(policy))
(root/"capture").write_text(json.dumps(source))
source["assets"][0]["runs"][0]["feed"] = "retired"
(root/"stale").write_text(json.dumps(source))
PY
openssl pkeyutl -sign -inkey "$tmp/signing.key" -rawin -in "$tmp/capture" -out "$tmp/capture.sig"
scope=(--stream payments --policy "$tmp/scope")
verify=("${scope[@]}" --key "$tmp/producer.pem")
"$tmp/platform" track --config "$tmp/app_a" "${scope[@]}" --interval 300
if "$tmp/platform" stream-ready --config "$tmp/read_a" "${verify[@]}" 2>"$tmp/error"; then exit 1; fi
# A valid producer signature must not override an obsolete engine feed.
openssl pkeyutl -sign -inkey "$tmp/signing.key" -rawin -in "$tmp/stale" -out "$tmp/stale.sig"
if "$tmp/platform" renew --config "$tmp/app_a" "${verify[@]}" --input "$tmp/stale" --signature "$tmp/stale.sig" >"$tmp/rejected-stale" 2>"$tmp/error"; then exit 1; fi
test ! -s "$tmp/rejected-stale"
if "$tmp/platform" stream-ready --config "$tmp/read_a" "${verify[@]}" 2>"$tmp/error"; then exit 1; fi
echo "Rejected correctly signed capture with a retired feed"
for attempt in 1 2; do
  "$tmp/platform" renew --config "$tmp/app_a" "${verify[@]}" --input "$tmp/capture" --signature "$tmp/capture.sig" > "$tmp/renew-$attempt"
done
python3 -B - "$tmp" <<'PY'
import json, pathlib, sys
a,b = (json.loads((pathlib.Path(sys.argv[1])/f"renew-{n}").read_text()) for n in [1,2])
if a["job"] != b["job"] or a["created"] is not True or b["created"] is not False:
    raise SystemExit("duplicate renewal")
PY
if "$tmp/platform" current --config "$tmp/read_a" "${verify[@]}" >"$tmp/waiting" 2>"$tmp/error"; then exit 1; fi
test ! -s "$tmp/waiting"
"$tmp/platform" worker --config "$tmp/work_a" --cpu 500 --memory 256 --once
"$tmp/platform" current --config "$tmp/read_a" "${verify[@]}" > "$tmp/current"
grep -q '"snapshot_authentication"' "$tmp/current"
if "$tmp/platform" stream-ready --config "$tmp/app_a" "${verify[@]}" 2>"$tmp/error"; then exit 1; fi
"$tmp/platform" stream-ready --config "$tmp/read_a" "${verify[@]}"
go test -count=1 -race ./internal/console -run '^TestCurrentConsole$' -v
"$tmp/platform" streams --config "$tmp/read_a" >"$tmp/schedules"
grep -q '"payments"' "$tmp/schedules"
echo "Authenticated renewal, duplicate suppression and current assessment verified"
