#!/usr/bin/env bash
# Only synthetic files from a disposable directory enter the worker.
set -euo pipefail
umask 077
runtime=${1:-podman}
extra=()
label=
case "$runtime" in
  docker) ;;
  podman)
    [[ $(podman info --format '{{.Host.Security.Rootless}}') == true ]]
    [[ $(podman info --format '{{.Host.CgroupsVersion}}') == v2 ]]
    label=,Z
    extra=(--userns=keep-id --read-only-tmpfs=false)
    ;;
  *) exit 2 ;;
esac
[[ $(id -u) != 0 ]]
tmp=$(mktemp -d)
tag=localhost/krino-results-test:$(basename "$tmp" | tr '[:upper:]' '[:lower:]')
cleanup() {
  if [[ -s "$tmp/id" ]]; then "$runtime" image rm "$tag" >/dev/null || echo 'Test image cleanup failed' >&2; fi
  rm -rf -- "$tmp"
}
trap cleanup EXIT
mkdir "$tmp"/{build,input,output}
CGO_ENABLED=0 go build -trimpath -o "$tmp/build/krino" ./cmd/krino
chmod 0555 "$tmp/build/krino"
cat > "$tmp/build/Dockerfile" <<'BUILD'
FROM scratch
COPY krino /krino
USER 65532:65532
ENTRYPOINT ["/krino","import-results"]
BUILD
"$runtime" build --network=none --pull=false --iidfile "$tmp/id" -t "$tag" "$tmp/build"
image=$(cat "$tmp/id")
[[ "$image" =~ ^(sha256:)?[0-9a-f]{64}$ ]]
cp testdata/results.json "$tmp/input/mixed.json"
python3 -B - "$tmp/input" <<'PY'
import json, pathlib, sys
root = pathlib.Path(sys.argv[1])
doc = json.loads((root / "mixed.json").read_text())
doc["assets"] = doc["assets"][:1]
(root / "full.json").write_text(json.dumps(doc))
doc["assets"][0]["runs"][-1]["report"]["manifest_hash"] = "sha256:" + "b"*64
(root / "broken.json").write_text(json.dumps(doc))
PY
for name in full mixed broken; do
  status=0
  timeout 60s "$runtime" run --rm --pull=never --read-only --network=none --cap-drop=ALL \
    --security-opt=no-new-privileges --user "$(id -u):$(id -g)" --memory=384m --cpus=0.5 --pids-limit=32 \
    "${extra[@]}" -v "$tmp/input:/input:ro$label" -v "$tmp/output:/output:rw$label" \
    "$image" --input "/input/$name.json" --output "/output/$name.json" --require-complete \
    >"$tmp/stdout" 2>"$tmp/stderr" || status=$?
  [[ ! -s "$tmp/stdout" ]]
  case "$name" in
    full) [[ $status == 0 ]] ;;
    mixed) [[ $status == 1 ]] && grep -Fq 'incomplete coverage for 3' "$tmp/stderr" || exit 1 ;;
    broken)
      [[ $status == 1 && ! -e "$tmp/output/broken.json" ]]
      grep -Fq 'manifest mismatch' "$tmp/stderr"
      continue ;;
  esac
  [[ $(stat -c %a "$tmp/output/$name.json") == 600 ]]
  "$tmp/build/krino" import-results --input "$tmp/input/$name.json" | cmp - "$tmp/output/$name.json"
  "$tmp/build/krino" report --snapshot "$tmp/output/$name.json" --format html >"$tmp/report.html"
  grep -Fq 'GHSA-DEMO-0000-0001' "$tmp/report.html"
done
echo "Validated complete, incomplete and rejected offline imports under $runtime"
