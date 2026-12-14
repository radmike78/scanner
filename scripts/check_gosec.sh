#!/usr/bin/env bash
# Development dependency only. Never send repository source or reports to a service.
set -euo pipefail
umask 077
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
export GOTOOLCHAIN=local GOSUMDB=sum.golang.org
tool="$tmp/gosec"
(
  cd "$tmp"
  GOBIN="$tmp" go install github.com/securego/gosec/v2/cmd/gosec@v2.30.0
)
go version -m "$tool" | grep -Fx $'\tmod\tgithub.com/securego/gosec/v2\tv2.30.0\th1:67aF6LHa7SAL6QEc4es857GrXTT50gUqmrl0XPhtDx0='
export GOFLAGS=-mod=readonly GOPROXY=off GOMAXPROCS=2
"$tool" -fmt=json -out="$tmp/normal.json" ./... >"$tmp/normal.log" 2>&1 || {
  echo "Gosec failed. Review private diagnostics locally." >&2
  exit 1
}
# The second pass forces every annotated site back into the report. Accept
# the findings exit status only after checking every raw location and hash.
status=0
"$tool" -nosec=true -fmt=json -out="$tmp/raw.json" ./... >"$tmp/raw.log" 2>&1 || status=$?
test "$status" -eq 1
python3 -IB scripts/gosec_gate.py scripts/gosec-reviewed.json "$tmp/normal.json" "$tmp/raw.json"
