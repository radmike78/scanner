#!/usr/bin/env bash
# Local rendering only. Never contact an API server or install a release.
set -euo pipefail
umask 077
out=$(mktemp -d)
trap 'rm -rf -- "$out"' EXIT
# Disregard user plugins, cached repositories and Kubernetes credentials.
export HELM_PLUGINS="$out/plugins" HELM_CACHE_HOME="$out/cache"
export HELM_CONFIG_HOME="$out/config" HELM_DATA_HOME="$out/data" KUBECONFIG="$out/no-kubeconfig"
chart=deploy/results
digest="sha256:$(printf 'd%.0s' {1..64})"
render() {
  helm template krino-results "$chart" --namespace krino-results "$@"
}
reject() {
  if render "$@" > /dev/null 2>&1; then
    echo "Unsafe Helm configuration rendered" >&2
    exit 1
  fi
}
reject
reject --set platform=kubernetes --set runJob=true
reject --set platform=openshift --set runJob=true --set-string digest="sha256:$(printf '0%.0s' {1..64})"
reject --set platform=openshift --set runJob=true --set-string digest=latest
reject --set platform=kubernetes --set image=other
reject --set platform=kubernetes --namespace default
reject --set platform=kubernetes --set-string runJob=false
for platform in kubernetes openshift; do
  render --set platform="$platform" > "$out/controls-$platform.yaml"
  render --set platform="$platform" --set runJob=true --set-string digest="$digest" > "$out/results-$platform.yaml"
  scripts/render_results.sh "$platform" "$digest" > "$out/reference-$platform.yaml"
done
KRINO_RENDER_DIR="$out" go test -count=1 ./deploy -run '^TestResultImport(Job|Chart)$'
