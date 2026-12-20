#!/bin/bash
# CI only. New, inert, UID-owned Debian data packages on an offline layer
# derived from the already verified disposable Python lab.
set -euo pipefail
umask 077
test "$(id -u)" != 0
test "$(podman --remote=false info --format '{{.Host.Security.Rootless}}')" = true
[[ ${1:-} =~ ^[0-9a-f]{64}$ ]]
ctx=$(mktemp -d)
trap 'rm -rf -- "$ctx"' EXIT
cd deploy/automation
mkdir -p "$ctx/worker/project/roles/package_trial/tasks"
cp runner.py package_trial.py test_package.py "$ctx/worker/"
cp project/package.yml "$ctx/worker/project/"
cp project/roles/package_trial/tasks/main.yml "$ctx/worker/project/roles/package_trial/tasks/"
cat >"$ctx/Containerfile" <<'BUILD'
ARG LOCAL_BASE
FROM ${LOCAL_BASE}
USER 0
RUN . /etc/os-release && test "$ID-$VERSION_ID" = debian-12 && test ! -e /usr/bin/python3 && ln -s /usr/local/bin/python /usr/bin/python3
COPY --chown=65534:65534 worker /opt/krino/
USER 65534:65534
WORKDIR /opt/krino
RUN ["/usr/bin/python3","-IB","-c","import os,runpy,pathlib; os.umask(0o077); runpy.run_path('test_package.py')['build'](pathlib.Path.cwd(), 'debian-12')"]
WORKDIR /tmp
ENTRYPOINT ["/usr/bin/python3","-IB","/opt/krino/runner.py"]
BUILD
podman --remote=false build --no-cache --pull=never --network=none --build-arg "LOCAL_BASE=$1" --iidfile "$ctx/id" "$ctx"
id=$(sed 's/^sha256://' "$ctx/id")
[[ "$id" =~ ^[0-9a-f]{64}$ ]]
pin=$(podman --remote=false run --pull=never --rm --network=none --http-proxy=false --image-volume=ignore \
    --read-only --read-only-tmpfs=false --ipc=private --security-opt=no-new-privileges --cap-drop=all \
    --user=65534:65534 --pids-limit=32 --memory=128m --cpus=1 --timeout=10 \
    --entrypoint=/usr/bin/sha256sum "$id" /opt/krino/packages/catalog.json)
pin=${pin%% *}
[[ "$pin" =~ ^[0-9a-f]{64}$ ]]
cd ../..
KRINO_DISPOSABLE_PACKAGE_IMAGE="$id" KRINO_DISPOSABLE_PACKAGE_CATALOG="$pin" \
    go test -v -count=1 -run '^TestRootlessPackageLab$' ./internal/automation

# Reuse the pinned public inputs already in the disposable lab. No downloads,
# credentials, writable bind mounts or external image names enter this step.
mkdir "$ctx/wheels"
for version in 2024.6.2 2026.11.20; do
    name="certifi-$version-py3-none-any.whl"
    podman --remote=false run --pull=never --rm --network=none --http-proxy=false --image-volume=ignore \
      --read-only --read-only-tmpfs=false --ipc=private --security-opt=no-new-privileges --cap-drop=all \
      --user=65534:65534 --pids-limit=32 --memory=128m --cpus=1 --timeout=10 \
      --entrypoint=/bin/cat "$1" "/opt/lab/wheels/$name" >"$ctx/wheels/$name"
done
KRINO_TEST_ASSEMBLY_ONLY=0 bash scripts/test_held_runtime.sh "$ctx/wheels"
