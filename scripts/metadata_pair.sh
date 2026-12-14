#!/usr/bin/env bash
# CI only. Fixed public archives, private ephemeral runner. No target argument.
set -euo pipefail
umask 077
[[ $# == 0 && ${GITHUB_ACTIONS:-} == true && $(id -u) != 0 ]] || exit 2
tmp=$(mktemp -d)
tag=localhost/krino-pair:$(basename "$tmp" | tr '[:upper:]' '[:lower:]')
cleanup() {
  if [[ -s "$tmp/id" ]]; then docker image rm "$tag" >/dev/null || echo 'Local cleanup failed' >&2; fi
  rm -rf -- "$tmp"
}
trap cleanup EXIT
mkdir -p "$tmp/build/testdata" "$tmp/trivy/db" "$tmp/grype" "$tmp/import"
fetch() {
  curl --fail --silent --show-error --location --proto '=https' --proto-redir '=https' \
    --max-time 360 --retry 2 --max-filesize "$3" --output "$tmp/$1" "$2"
  echo "$4  $tmp/$1" | sha256sum -c -
}
fetch trivy.tgz https://github.com/aquasecurity/trivy/releases/download/v0.77.0/trivy_0.77.0_Linux-64bit.tar.gz \
  60000000 c9504e6ff8184b91e8e7266c84ad8538f76347f1e5488e07cb083855883cd9a6
fetch grype.tgz https://github.com/anchore/grype/releases/download/v0.122.1/grype_0.122.1_linux_amd64.tar.gz \
  40000000 f1ba7e2917ee1395618de20a98da0aa7c0fb1788927797651047c50502a37538
python3 -B scripts/feed_lock.py stage "$tmp/media" --check-parent > "$tmp/approved"
mkdir "$tmp/snapshots"
scripts/test_feed_handoff.sh "$tmp/media" "$tmp/snapshots" > "$tmp/verified"
cmp "$tmp/approved" "$tmp/verified"
mapfile -t archives < "$tmp/verified"
[[ ${#archives[@]} == 2 ]]
# Extract only selected data streams from the verified archives.
for tool in trivy grype; do
  tar -xOzf "$tmp/$tool.tgz" "$tool" >"$tmp/build/$tool"
  tar -xOzf "$tmp/$tool.tgz" LICENSE >"$tmp/$tool.LICENSE"
done
for db in metadata.json trivy.db; do
  tar -xOzf "$tmp/snapshots/${archives[0]}" "$db" > "$tmp/trivy/db/$db"
done
(
  cd "$tmp/build"
  echo 'ced1c210b96d6c27142c6d08b2abcd5a818cc3248c9d98deb23e8f93ed39ac37  trivy' | sha256sum -c -
  echo '322a7839c1c9f6c1b6ac0aa6b61a7d94139b7f24780b82a05b63caab56d4286b  grype' | sha256sum -c -
)
GOCACHE="$tmp/go-build-cache" CGO_ENABLED=0 go test -trimpath -c -o "$tmp/build/pair" ./internal/advisoryfixture
cp internal/advisoryfixture/testdata/1.2.{5,6}.json "$tmp/build/testdata/"
(cd "$tmp/build/testdata" && python3 -IB "$OLDPWD/scripts/testdata/inert_images.py")
chmod 0555 "$tmp/build/"{pair,trivy,grype}
chmod 0755 "$tmp/build/testdata"
chmod 0444 "$tmp/build/testdata/"*.{json,tar}
cat >"$tmp/build/Dockerfile" <<'BUILD'
FROM scratch
COPY pair trivy grype /
COPY testdata /testdata
WORKDIR /
USER 65532:65532
ENTRYPOINT ["/pair","-test.v","-test.timeout=180s"]
BUILD
docker build --network=none --pull=false --iidfile "$tmp/id" -t "$tag" "$tmp/build"
image=$(cat "$tmp/id")
[[ "$image" =~ ^sha256:[a-f0-9]{64}$ ]]
# Reclaim only our private intermediate files after validating the image.
# Keep both active feed snapshots and the extracted read-only Trivy database.
rm -rf -- "$tmp/media" "$tmp/build" "$tmp/go-build-cache"
rm -- "$tmp/trivy.tgz" "$tmp/grype.tgz"
# Docker on the disposable runner maps the runner UID to its private bind mounts.
common=(--rm --pull=never --network=none --read-only --cap-drop=all --security-opt=no-new-privileges
  --user "$(id -u):$(id -g)" --cpus=2 --memory=4g --memory-swap=4g --pids-limit=96
  --tmpfs /tmp:rw,noexec,nosuid,nodev,size=32m,mode=1777)
# SQLite index creation needs external sort space. Only the isolated
# import gets a disposable, file-size-limited disk mount. The comparison
# gets neither this directory nor write access to either database.
available=$(df -B1 --output=avail "$tmp" | tail -1)
echo "Free bytes before isolated database import: $available"
test "$available" -gt 8589934592
timeout 360s docker run "${common[@]}" --ulimit fsize=5368709120:5368709120 \
  -v "$tmp/import:/stage:rw" -e TMPDIR=/stage -e SQLITE_TMPDIR=/stage \
  -v "$tmp/snapshots/${archives[1]}:/db.tar.zst:ro" -v "$tmp/grype:/grype-data:rw" \
  -e HOME=/tmp -e GRYPE_DB_CACHE_DIR=/grype-data -e GRYPE_CHECK_FOR_APP_UPDATE=false \
  -e GRYPE_DB_AUTO_UPDATE=false --entrypoint /grype "$image" db import /db.tar.zst
du -sb "$tmp/grype" "$tmp/trivy"
timeout 200s docker run "${common[@]}" -v "$tmp/grype:/grype-data:ro" -v "$tmp/trivy:/trivy-data:ro" \
  -e HOME=/tmp -e KRINO_FIXED_PAIR=1 -e GOMAXPROCS=2 "$image"
