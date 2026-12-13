#!/usr/bin/env bash
# No cluster access. Both namespace and image location are fixed.
set -euo pipefail
if [[ $# != 2 || ( $1 != kubernetes && $1 != openshift ) ]]; then
  echo "Expected kubernetes or openshift and a private image digest" >&2
  exit 2
fi
if [[ ! $2 =~ ^sha256:[0-9a-f]{64}$ || $2 =~ ^sha256:0{64}$ ]]; then
  echo "Nonzero SHA-256 required" >&2
  exit 2
fi
rendered=$(kustomize build "deploy/results/$1")
[[ "$rendered" == *"sha256:REQUIRED_IMAGE_DIGEST"* ]] || exit 1
printf '%s\n' "${rendered//sha256:REQUIRED_IMAGE_DIGEST/$2}"
