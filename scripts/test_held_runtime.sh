#!/usr/bin/env bash
# Disposable Linux amd64 worker only. No arbitrary input image or program.
set -euo pipefail
umask 077
test "$(id -u)" != 0
[[ $# == 1 ]]
root=$PWD
work=$(mktemp -d)
trap 'chmod -R u+w "$work"; rm -rf -- "$work"' EXIT
mkdir -p "$work"/{approved-project/wheels,candidates,scripts,deploy/automation/image}
cp scripts/{application_build,dependency_build,project_resolve,node_resolve,node_isolation,pep621}.py "$work/scripts/"
cp deploy/automation/image/{pythonlock,provider}.py "$work/deploy/automation/image/"
for version in 2024.6.2 2026.11.20;do
  install -m 0400 "$1/certifi-$version-py3-none-any.whl" "$work/approved-project/wheels/"
done
chmod 0500 "$work/approved-project/wheels"
base=$(cd "$work/approved-project"; /usr/bin/python3 -IB "$root/scripts/runtime_smoke.py")
chmod 0400 "$work/approved-project/runtime.tar"
KRINO_TEST_RUNTIME_DIR="$work" KRINO_TEST_BASE_MANIFEST="$base" \
  go test -v -count=1 -run '^TestHeldRuntime$' ./cmd/krino-trial
archive=("$work"/candidates/*/held.tar)
[[ ${#archive[@]} == 1 ]]
if [[ ${KRINO_TEST_ASSEMBLY_ONLY:-} == 1 ]];then
  echo 'Image assembled. Runtime test skipped by local request.'
  exit 0
fi
test "$(podman --remote=false info --format '{{.Host.Security.Rootless}}')" = true
# Pin the config ID of the exact signed manifest. Do not run any tag.
config=$(python3 -IB - "${archive[0]}" "$(cat "$work/candidate")" <<'PY'
import sys, json, hashlib, tarfile, re
with tarfile.open(sys.argv[1],mode="r:") as reader:
    def checked(digest):
        if not re.fullmatch('sha256:[a-f0-9]{64}', digest):
            raise ValueError("digest")
        raw=reader.extractfile("blobs/sha256/"+digest[7:]).read()
        if hashlib.sha256(raw).hexdigest()!=digest[7:]:
            raise ValueError("identity")
        return json.loads(raw)
    config=checked(sys.argv[2])["config"]["digest"]
    checked(config)
    print(config[7:])
PY
)
podman --remote=false load -i "${archive[0]}"
for attempt in 1 2;do
  result=$(podman --remote=false run --rm --pull=never --network=none --read-only --read-only-tmpfs=false \
    --http-proxy=false --image-volume=ignore --ipc=private --security-opt=no-new-privileges --cap-drop=all \
    --pids-limit=32 --memory=128m --cpus=1 --timeout=15 "$config")
  [[ "$result" == 'freight 975 certifi 2026.11.20 roots 113' ]]
  echo "Controlled run $attempt passed for $config. $result"
done
