#!/usr/bin/env bash
# Render only. Neither the cluster API nor a registry is contacted.
set -euo pipefail
if [[ $# != 3 || ( $1 != kubernetes && $1 != openshift ) ]]; then
  echo 'Expected kubernetes or openshift, worker digest, artifact manifest digest' >&2
  exit 2
fi
for pin in "$2" "$3"; do
  if [[ ! "$pin" =~ ^sha256:[0-9a-f]{64}$ || "$pin" =~ ^sha256:0{64}$ ]]; then
    echo 'A nonzero sha256 digest is required for each input' >&2
    exit 2
  fi
done
rendered=$(kustomize build "deploy/integrity/$1")
[[ "$rendered" == *"sha256:REQUIRED_WORKER_DIGEST"* && "$rendered" == *"sha256:REQUIRED_MANIFEST_DIGEST"* ]] || exit 1
rendered=${rendered//sha256:REQUIRED_WORKER_DIGEST/$2}
printf '%s\n' "${rendered//sha256:REQUIRED_MANIFEST_DIGEST/$3}"
