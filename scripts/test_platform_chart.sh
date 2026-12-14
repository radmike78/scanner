#!/usr/bin/env bash
set -euo pipefail
umask 077
out=$(mktemp -d)
trap 'rm -rf -- "$out"' EXIT
export HELM_PLUGINS="$out/plugins" HELM_CACHE_HOME="$out/cache"
export HELM_CONFIG_HOME="$out/config" HELM_DATA_HOME="$out/data" KUBECONFIG="$out/no-kubeconfig"
digest="sha256:$(printf 'd%.0s' {1..64})"
job=11111111-2222-4333-8444-555555555555
render() {
  helm template krino-platform deploy/platform --namespace krino-platform --set-string platform="$1",digest="$2",databaseIP="$3",job="$4"
}
render_current() {
  helm template krino-platform deploy/platform --namespace krino-platform --set-string platform="$1",digest="$digest",databaseIP=10.20.30.40,stream="$2",job="${3:-}"
}
for target in kubernetes openshift; do
  scripts/render_platform.sh "$target" "$digest" 10.20.30.40 "$job" > "$out/platform-$target.yaml"
  render "$target" "$digest" 10.20.30.40 "$job" > "$out/helm-$target.yaml"
  scripts/render_platform.sh "$target" "$digest" 10.20.30.40 --stream payments > "$out/current-$target.yaml"
  render_current "$target" payments > "$out/helm-current-$target.yaml"
done
if render_current kubernetes payments "$job" >/dev/null 2>&1; then exit 1; fi
for label in "" "PAYMENTS" "other/tenant" "two words" "-switch" "x$(printf 'x%.0s' {1..48})"; do
  if render_current kubernetes "$label" >/dev/null 2>&1 || scripts/render_platform.sh kubernetes "$digest" 10.20.30.40 --stream "$label" >/dev/null 2>&1; then
    echo 'unexpected stream name accepted' >&2
    exit 1
  fi
done
reject() {
  if render "$@" >/dev/null 2>&1 || scripts/render_platform.sh "$@" >/dev/null 2>&1; then
    echo 'unexpected platform configuration accepted' >&2
    exit 1
  fi
}
reject kubernetes latest 10.20.30.40 "$job"
reject kubernetes "$digest" 10.20.30.40 ""
reject openshift "$digest" 203.0.113.10 "$job"
reject openshift "$digest" 10.0.0.0/8 "$job"
reject kubernetes "$digest" 10.256.1.1 "$job"
KRINO_PLATFORM_RENDER="$out" KRINO_COMPARE_HELM=1 go test -count=1 ./deploy -run '^TestPlatformDeployment$'
