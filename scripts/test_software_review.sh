#!/usr/bin/env bash
# Private opt-in test called only from scripts/test_platform.sh local software.
set -euo pipefail
umask 077
tmp=$1
[[ "$tmp" == /tmp/krino-pg.* && "$KRINO_TEST_SOCKET" == "$tmp/socket" ]]
[[ "${SYFT_BIN:?}" == /* && "${COSIGN_BIN:?}" == /* && "${WHEEL_DIR:?}" == /* && "${LAB_RECEIPT:?}" == /* ]]
[[ $(sha256sum -- "$COSIGN_BIN" | cut -d' ' -f1) == 318a99ade4156a0c4113aa983b46c0a0830fa7896a096c63121ee47b610a94c6 ]]
wheel="$WHEEL_DIR/certifi-2024.6.2-py3-none-any.whl"
[[ $(sha256sum -- "$wheel" | cut -d' ' -f1) == ddc6c8ce995e6987e7faf5e3f1b02b302836a0e5d98ece18392cb1a36c72ad56 ]]
go build -mod=readonly -o "$tmp/krino" ./cmd/krino
mkdir "$tmp/review"
cd "$tmp/review"
cli="$tmp/platform"
"$tmp/krino" sbom generate --artifact "$wheel" --syft "$SYFT_BIN" --application "TLS lab" --output initial.results > file.json
"$tmp/krino" rehearse --observations "$LAB_RECEIPT" --format before > observations.json
rev=$(sha256sum initial.results | cut -d' ' -f1)
"$cli" submit --config "$tmp/app_a" --input "$PWD/initial.results" --format results --revision "$rev" > receipt
job=$(python3 -IB -c 'import json;print(json.load(open("receipt"))["job"])')
worker(){ "$cli" worker --config "$tmp/work_a" --once; }
worker
"$cli" software-context --config "$tmp/read_a" --job "$job" > context.json

# Disposable offline reviewer. Only the signer receives the password.
password=$(openssl rand -hex 24)
signer(){ env -i HOME="$PWD" PATH="$PATH" COSIGN_PASSWORD="$password" "$COSIGN_BIN" "$@"; }
signer generate-key-pair --output-key-prefix reviewer
chmod 600 reviewer.pub
printf '%s\n' '{"mediaType":"application/vnd.dev.sigstore.signingconfig.v0.2+json"}' > offline.json
pin=$(openssl pkey -pubin -in reviewer.pub -outform DER | sha256sum | cut -d' ' -f1)
proof=(--job "$job" --key "$PWD/reviewer.pub" --key-sha256 "$pin")
watch=("$cli" software-watch --config "$tmp/app_a" "${proof[@]}" --input "$PWD/decision.json" --signature "$PWD/decision.sig")
status=("$cli" software-status --config "$tmp/read_a" "${proof[@]}")
python3 -IB - <<'PY'
from pathlib import Path
import datetime as dt, hashlib, json
context=json.loads(Path("context.json").read_bytes())
decision=context["review_template"]
package,=context["inventory"]["packages"]
now=dt.datetime.now(dt.UTC)
replay=Path("observations.json").read_bytes()
decision.update(source="Isolated certifi replay under evaluation key",observations=[],
                feed_sha256=hashlib.sha256(replay).hexdigest(),
                issued_at=now.isoformat(),expires_at=(now+dt.timedelta(hours=1)).isoformat())
for finding in json.loads(replay)["instances"]:
    assert finding["component"]==package["name"] and finding["installed"]==package["version"]
    item={k:v for k,v in finding["evidence"][0].items()
          if k in ("severity","package_scope","proposal","source_advisory","impact","disposition","context")}
    item.update(component=package["id"],advisory=finding["advisory"],installed=finding["installed"])
    decision["observations"].append(item)
Path("decision.json").write_text(json.dumps(decision))
PY
signer sign-blob --key reviewer.key --signing-config offline.json --bundle decision.sig --yes decision.json
unset password
chmod 600 decision.sig
# First poll sees an empty inbox. Deliver both files later and require a
# subsequent scheduled poll to accept the signed decision without a restart.
mv decision.json pending.json
mv decision.sig pending.sig
"${watch[@]}" --interval 30 > event.json 2> watch.log &
watcher=$!
trap 'kill "$watcher" 2>/dev/null || true; wait "$watcher" 2>/dev/null || true' EXIT
for _ in {1..100}; do
  if grep -q 'software review not applied' watch.log; then break; fi
  sleep 0.1
done
grep -q 'software review not applied' watch.log
test ! -s event.json
mv pending.json decision.json
mv pending.sig decision.sig
for _ in {1..45}; do
  if grep -q '"created":true' event.json; then break; fi
  sleep 1
done
grep -q '"created":true' event.json
kill -TERM "$watcher"
wait "$watcher"
trap - EXIT
echo "Delayed signed decision picked up by scheduled poll. Shutdown completed."
if "${status[@]}" >/dev/null 2>rejection; then exit 1; fi
worker
"${watch[@]}" > repeated.json
"${status[@]}" > latest.json
"${status[@]}" --dashboard > latest.html
python3 -IB - <<'PY'
import json
event=json.load(open("event.json"))
repeat=json.load(open("repeated.json"))
p=json.load(open("latest.json"))
assert event["created"] and not repeat["created"] and event["job"]==repeat["job"]
assert p["software_review"]["notices"]==event["notices"]
assert p["software_review"]["job"]==event["job"]
assert sum(n["change"]=="new_observation" for n in event["notices"])==2
assert sum(n["change"]=="new_proposal" for n in event["notices"])==2
assert len(p["campaigns"])==1 and p["campaigns"][0]["action"]=="certifi=2026.11.20"
assert p["totals"]["incomplete_runs"]==4 and len(p["comparison"]["newly_observed"])==2
PY
echo "Real Syft inventory and Cosign review persisted. Two observations, one held campaign, four gaps. Duplicate ignored."
