#!/bin/sh
# Builds the files of a Krino release: one static binary for each platform,
# the list of what went into each, and one checksum file over all of them.
#
#   scripts/release_build.sh VERSION OUTPUT_DIRECTORY
#
# The same source and the same Go toolchain give the same bytes, whoever
# runs this and wherever: nothing about the machine, the directory or the
# time of day goes into a binary. That is what lets anybody rebuild a
# release and compare it with the published checksums.
set -eu

version="${1:?usage: scripts/release_build.sh VERSION OUTPUT_DIRECTORY}"
out="${2:?usage: scripts/release_build.sh VERSION OUTPUT_DIRECTORY}"

case "$version" in
  v[0-9]*.[0-9]*.[0-9]*) ;;
  *) echo "the version looks like v1.2.3, not $version" >&2; exit 2 ;;
esac
if [ -e "$out" ] && [ -n "$(ls -A "$out" 2>/dev/null)" ]; then
  echo "$out is not empty; give a new or empty directory" >&2
  exit 2
fi
mkdir -p "$out"
root="$(cd "$(dirname "$0")/.." && pwd)"
cd "$root"

for target in linux/amd64 linux/arm64 darwin/amd64 darwin/arm64 windows/amd64; do
  os="${target%/*}"
  arch="${target#*/}"
  name="krino_${version}_${os}_${arch}"
  [ "$os" = windows ] && name="$name.exe"
  CGO_ENABLED=0 GOOS="$os" GOARCH="$arch" GOFLAGS=-mod=readonly \
    go build -trimpath -buildvcs=false \
      -ldflags "-s -w -buildid= -X main.version=${version#v}" \
      -o "$out/$name" ./cmd/krino
  # What is inside it, in a form other tools read.
  go version -m "$out/$name" | python3 -IB scripts/release_sbom.py "$name" "${version#v}" > "$out/$name.cdx.json"
done

cp LICENSE "$out/LICENSE"
(cd "$out" && sha256sum -- * > SHA256SUMS)
echo "built $(ls "$out" | wc -l) files in $out"
