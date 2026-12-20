#!/usr/bin/env bash
# Tools and advisory data stay outside the build, source tree and artifacts.
set -euo pipefail
umask 077
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
export GOBIN="$tmp" GOTOOLCHAIN=local GOSUMDB=sum.golang.org
(
  cd "$tmp"
  go install golang.org/x/vuln/cmd/govulncheck@v1.11.0
  go install sigs.k8s.io/kustomize/kustomize/v5@v5.8.3
)
go version -m "$tmp/govulncheck" | grep -Fx $'\tmod\tgolang.org/x/vuln\tv1.11.0\th1:iRXbH7VKDQgmgSut6EX60AYCaBK9i5DWWe7jpwj7QWw='
go version -m "$tmp/kustomize" | grep -Fx $'\tmod\tsigs.k8s.io/kustomize/kustomize/v5\tv5.8.3\th1:SJXKgCEb4Ru+8PrhwQ+ORAASc2rPWBneHjh4fKTXPWY='
"$tmp/kustomize" build deploy > "$tmp/operator.yaml"
"$tmp/kustomize" build deploy/admission > "$tmp/admission.yaml"
test -s "$tmp/operator.yaml" && test -s "$tmp/admission.yaml" || exit 1
curl --fail --silent --show-error --location --proto '=https' --proto-redir '=https' \
  --max-filesize 104857600 --max-time 120 --retry 2 -o "$tmp/db.zip" https://vuln.go.dev/vulndb.zip
python3 -B scripts/advisories.py "$tmp/db.zip" "$tmp/db"
# The chart renderer is a separate development tool. Build from the locked
# module graph with the project toolchain, then check it before executing.
(
  cd scripts/helm
  CGO_ENABLED=0 go build -mod=readonly -o "$tmp/helm" helm.sh/helm/v4/cmd/helm
  go mod verify
)
git diff --exit-code -- scripts/helm/go.mod scripts/helm/go.sum
export GOPROXY=off GOFLAGS=-mod=readonly
PATH="$tmp:$PATH" KRINO_TEST_KUSTOMIZE=1 KRINO_TEST_HELM=1 go test -count=1 -run '^(TestKustomizeReviewRoundTrip|TestOwnerRenderers)$' ./pkg/kube
"$tmp/govulncheck" -db "file://$tmp/db" -show version -C cmd/krino -scan=module
"$tmp/govulncheck" -db "file://$tmp/db" -show version -scan=package -test ./...
git diff --exit-code -- go.mod go.sum

# Exercise both opt-in overlays with synthetic digest values. No cluster access.
for platform in kubernetes openshift; do
  PATH="$tmp:$PATH" scripts/render_integrity.sh "$platform" \
    "sha256:$(printf 'a%.0s' {1..64})" "sha256:$(printf 'b%.0s' {1..64})" > "$tmp/$platform.yaml"
done
KRINO_RENDER_DIR="$tmp" go test -count=1 -run '^TestRenderedWorker$' ./deploy

for platform in kubernetes openshift; do
  PATH="$tmp:$PATH" scripts/render_results.sh "$platform" \
    "sha256:$(printf 'd%.0s' {1..64})" > "$tmp/results-$platform.yaml"
done
KRINO_RENDER_DIR="$tmp" go test -count=1 -run '^TestResultImportJob$' ./deploy

"$tmp/govulncheck" -db "file://$tmp/db" -mode=binary -show version "$tmp/helm"
PATH="$tmp:$PATH" scripts/test_results_chart.sh
PATH="$tmp:$PATH" scripts/test_platform_chart.sh
