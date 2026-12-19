#!/usr/bin/env bash
# Test-only recorder on the disposable hosted runner, after the builder exits.
# No candidate release key or deployment authorization is created.
set -euo pipefail
umask 077
root="${RUNNER_TEMP:?}/image-lab"
cd "$root"
test "$(sha256sum cosign | cut -d' ' -f1)" = 318a99ade4156a0c4113aa983b46c0a0830fa7896a096c63121ee47b610a94c6
password=$(openssl rand -hex 32)
signer() { env -i PATH=/usr/bin:/bin HOME="$root" COSIGN_PASSWORD="$password" ./cosign "$@"; }
trap 'rm -f recorder.key' EXIT
printf '%s\n' '{"mediaType":"application/vnd.dev.sigstore.signingconfig.v0.2+json"}' >offline.json
signer generate-key-pair --output-key-prefix recorder
openssl pkey -pubin -in recorder.pub -outform der | sha256sum | cut -d' ' -f1 >public/recorder.pin
sha256sum source/authority.pem | cut -d' ' -f1 >public/authority.pin
cat public/{recorder,authority}.pin
start=$SECONDS
cp evaluation/*.metrics public/metrics.json
for f in evaluation/*/state.json; do
  dir="${f%/*}"
  label=$(python3 -IB -c 'import json,sys; r=json.load(open(sys.argv[1])); print("coordinated" if "lock_sha256" in r["candidate"] else r["family"] if r["state"]=="validation pending" else "negative")' "$f")
  case "$label" in debian|ubuntu|alpine|negative|coordinated) ;; *) exit 1;; esac
  out="public/$label"
  mkdir "$out"
  cp source/{plan.json,plan.sig,authority.pem} recorder.pub "$out"
  if [[ "$label" == coordinated && -f source/console.pem ]]; then
    cp decisions/{console.pem,request,approve} "$out/"
  fi
  cp "$f" "$out/record.json"
  cp "$dir/history.jsonl" "$out/"
  for stage in original candidate; do
    for item in syft-json spdx-json cyclonedx-json manifest.json Containerfile build.log; do
      cp "$dir/$stage/$item" "$out/$stage.$item"
    done
    if [[ $label == coordinated ]]; then
      cp "$dir/$stage/python-plan.json" "$out/"
      for item in requirements.in requirements.txt requirements.lock; do
        cp "$dir/$stage/$item" "$out/$stage.$item"
      done
    fi
    signer attest-blob --key recorder.key --signing-config offline.json --predicate "$out/$stage.cyclonedx-json" --type cyclonedx --bundle "$out/$stage.att" --yes "$out/$stage.manifest.json"
  done
  signer sign-blob --key recorder.key --signing-config offline.json --bundle "$out/record.bundle" --yes "$out/record.json"
  # An input signature tests the transport path without signing a held candidate.
  signer sign-blob --key recorder.key --signing-config offline.json --bundle "$out/original.bundle" --yes "$out/original.manifest.json"
done
echo "Recorded lab signatures and attestations in $((SECONDS-start)) seconds"
