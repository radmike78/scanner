#!/usr/bin/env bash
# Private offline acceptance with disposable signer and reviewer. No release keys.
set -euo pipefail
umask 077
for path in "${KRINO_BIN:?}" "${SYFT_BIN:?}" "${COSIGN_BIN:?}" "${WHEEL_DIR:?}"; do
  [[ "$path" = /* ]] || { echo 'Absolute paths required' >&2; exit 2; }
done
pin() { [[ $(sha256sum -- "$1" | cut -d' ' -f1) == "$2" ]] || { echo "Digest mismatch" >&2; exit 1; }; }
pin "$SYFT_BIN" 17cc40c1e40dbfdeb8c84b6d9928909bceb793f22e8a8023ef408625f1d96ec5
pin "$COSIGN_BIN" 318a99ade4156a0c4113aa983b46c0a0830fa7896a096c63121ee47b610a94c6
before="$WHEEL_DIR/certifi-2024.6.2-py3-none-any.whl"
after="$WHEEL_DIR/certifi-2026.11.20-py3-none-any.whl"
pin "$before" ddc6c8ce995e6987e7faf5e3f1b02b302836a0e5d98ece18392cb1a36c72ad56
pin "$after" 7422df25243767b9877031a2248cb14d09ddac9beee846f4cef3d5c9191d488f
scratch=$(mktemp -d)
trap 'rm -rf -- "$scratch"' EXIT
export HOME="$scratch"
cd "$scratch"
reject() {
  if "$@" >negative.json 2>negative.log; then echo "Unexpected acceptance" >&2; exit 1; fi
  grep -q '^krino:' negative.log
}
for stage in before after; do
  "$KRINO_BIN" sbom generate --syft "$SYFT_BIN" --application "TLS lab" --artifact "${!stage}" --output "$stage.results" > "$stage.json"
  python3 -IB - "$stage" <<'PY'
import base64, hashlib, json, pathlib, sys
def load(ext):
    return json.loads(pathlib.Path(sys.argv[1]+ext).read_bytes())
r = load(".json")
assert len(r["inventory"]["packages"]) == 1 and r["inventory"]["gaps"] == 0
for name, encoded in load(".results")["assets"][0]["documents"].items():
    data = base64.b64decode(encoded, validate=True)
    assert r["sources"][name] == hashlib.sha256(data).hexdigest()
    pathlib.Path(sys.argv[1]+"."+name).write_bytes(data)
PY
  for format in syft cyclonedx spdx; do
    "$KRINO_BIN" import-results --manifest "sha256:$(sha256sum "${!stage}"|cut -d' ' -f1)" --application "TLS lab" --captured "$(date -u +%FT%TZ)" "--$format" "$stage.$format" > snapshot
    grep -q 'pkg:pypi/certifi@' snapshot
  done
  reject "$KRINO_BIN" import-results --input "$stage.results" --require-complete
  echo "$stage inventory and three format imports passed"
done
"$KRINO_BIN" sbom compare --before before.results --after after.results > diff.json
python3 -IB - <<'PY'
import json
diff=json.load(open("diff.json"))
assert diff["added"] == ["pkg:pypi/certifi@2026.11.20"] and diff["removed"] == ["pkg:pypi/certifi@2024.6.2"]
PY
if [[ $# == 2 ]]; then
  [[ $1 = /* && $2 = /* ]]
  "$KRINO_BIN" sbom compare --before before.results --after after.results --observations "$1" > pass.json
  reject "$KRINO_BIN" sbom compare --before before.results --after after.results --observations "$2"
  grep -q 'candidate blocked' negative.log
  reject "$KRINO_BIN" sbom compare --before after.results --after before.results --observations "$1"
  echo 'Trial and recovery binding passed. Failed checks and reversed pair blocked.'
elif [[ $# != 0 ]]; then exit 2
else echo 'No lab observations supplied. Trial checks skipped.'
fi
# Keys generated only after collection. The password is scoped to Cosign.
password=$(openssl rand -hex 24)
signer() { env -i PATH="$PATH" HOME="$scratch" COSIGN_PASSWORD="$password" "$COSIGN_BIN" "$@"; }
printf '%s\n' '{"mediaType":"application/vnd.dev.sigstore.signingconfig.v0.2+json"}' > offline.json
for key in publisher reviewer; do
  signer generate-key-pair --output-key-prefix "$key"
  openssl pkey -pubin -in "$key.pub" -outform der | sha256sum | cut -d' ' -f1 > "$key.pin"
done
for stage in before after; do
  signer sign-blob --key publisher.key --signing-config offline.json --bundle "$stage.sig" --yes "${!stage}"
  signer attest-blob --key publisher.key --signing-config offline.json --predicate "$stage.cyclonedx" --type cyclonedx --bundle "$stage.att" --yes "${!stage}"
  "$KRINO_BIN" sbom verify --artifact "${!stage}" --key publisher.pub --key-sha256 "$(cat publisher.pin)" --signature "$stage.sig" --input "$stage.results" --attestation "$stage.att"
done
verify=("$KRINO_BIN" sbom verify --signature before.sig --key publisher.pub --key-sha256 "$(cat publisher.pin)")
cp "$before" changed
printf x >>changed
reject "${verify[@]}" --artifact changed
reject "${verify[@]}" --artifact "$before" --input before.results --attestation after.att
reject "${verify[@]}" --artifact "$before" --input after.results --attestation before.att
reject "$KRINO_BIN" sbom verify --signature before.sig --artifact "$before" --key reviewer.pub --key-sha256 "$(cat reviewer.pin)"
python3 -IB - <<'PY'
import base64, datetime, hashlib, json
data=json.load(open("before.results"))
asset=data["assets"][0]
docs=asset["documents"]
cdx=json.load(open("before.cyclonedx"))
cdx["serialNumber"]="urn:uuid:00000000-0000-4000-8000-000000000000"
docs["cyclonedx"]=base64.b64encode(json.dumps(cdx).encode()).decode()
json.dump(data,open("changed.results","w"))
docs["cyclonedx"]=base64.b64encode(open("before.cyclonedx","rb").read()).decode()
# A reviewer-provided regression observation. No live scanner claim.
pkg=json.load(open("before.json"))["inventory"]["packages"][0]
obs=dict(component=pkg["id"],installed=pkg["version"],advisory="CVE-2024-39689",severity="low",
         disposition="affected",proposal="certifi=2026.11.20",source_advisory="GHSA-248v-346w-9cwc")
asset["inventory_at"]=data["captured_at"]
asset["runs"]=[dict(engine="krino",status="partial",version="review-1",
    feed=hashlib.sha256(json.dumps(obs).encode()).hexdigest(),lineage="lab review",
    report=dict(asset=asset["id"],observations=[obs]))]
data["captured_at"]=datetime.datetime.now(datetime.UTC).isoformat()
json.dump(data,open("review.json","w"))
PY
"$KRINO_BIN" import-results --input changed.results > /dev/null
reject "${verify[@]}" --artifact "$before" --input changed.results --attestation before.att
signer sign-blob --key reviewer.key --signing-config offline.json --bundle review.sig --yes review.json
update=("$KRINO_BIN" sbom reassess --input review.json --key reviewer.pub --key-sha256 "$(cat reviewer.pin)" --signature review.sig)
"${update[@]}" --previous before.results --output retained.results > report.json
cmp review.json retained.results
grep -q 'CVE-2024-39689' report.json
reject "${update[@]}" --previous retained.results --output replay
reject "${update[@]}" --previous after.results --output crossed
reject "${update[@]}" --previous before.results --output retained.results
echo 'Offline bindings, tamper rejection, reviewer signature, reassessment history and replay checks passed.'
