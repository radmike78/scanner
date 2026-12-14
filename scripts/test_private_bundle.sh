#!/usr/bin/env bash
# Only disposable test credentials. Never sign a production artifact here.
set -euo pipefail
umask 077
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
mkdir "$tmp"/{first,second}
for dir in first second; do
  python3 -B scripts/private_bundle.py build "$tmp/$dir"
done
name=krino-linux-amd64
for suffix in zip intoto.json; do
  cmp "$tmp/first/$name.$suffix" "$tmp/second/$name.$suffix"
done
openssl genpkey -algorithm ED25519 -out "$tmp/test.key"
openssl pkey -in "$tmp/test.key" -pubout -out "$tmp/test.pem"
openssl pkeyutl -sign -rawin -inkey "$tmp/test.key" -in "$tmp/first/$name.intoto.json" -out "$tmp/first/$name.intoto.json.sig"
check=(python3 -B scripts/private_bundle.py verify "$tmp/first" --public-key "$tmp/test.pem")
rev=$(git rev-parse HEAD)
"${check[@]}" --revision "$rev"
stage=(python3 -B scripts/private_bundle.py stage "$tmp/first" --public-key "$tmp/test.pem" --revision "$rev")
"${stage[@]}"
staged="$tmp/first/staged-$rev"
python3 -IB "$staged/scripts/acceptance.py" staged "$staged" --revision "$rev"
if "${stage[@]}" 2>"$tmp/error"; then exit 1; fi
chmod 600 "$staged/README.txt"
printf x >> "$staged/README.txt"
if python3 -IB "$staged/scripts/acceptance.py" staged "$staged" --revision "$rev" 2>"$tmp/error"; then exit 1; fi
if "${check[@]}" --revision "$(printf '0%.0s' {1..40})" 2>"$tmp/error"; then exit 1; fi
openssl genpkey -algorithm ED25519 -out "$tmp/other.key"
openssl pkey -in "$tmp/other.key" -pubout -out "$tmp/other.pem"
if python3 -B scripts/private_bundle.py verify "$tmp/first" --public-key "$tmp/other.pem" --revision "$rev" 2>"$tmp/error"; then exit 1; fi
python3 -B - "$tmp/first/$name.zip" <<'PY'
import hashlib, sys, zipfile
with zipfile.ZipFile(sys.argv[1]) as z:
    lines = z.read("SHA256SUMS").decode().splitlines()
    if len(lines) + 1 != len(z.namelist()) or len(set(z.namelist())) != len(z.namelist()):
        raise ValueError("ambiguous package inventory")
    for line in lines:
        digest, name = line.split("  ", 1)
        if hashlib.sha256(z.read(name)).hexdigest() != digest:
            raise ValueError("bundle entry mismatch")
    for name in ("krino", "krino-platform", "krino-platform.oci.tar", "deploy/platform/Chart.yaml", "LICENSE"):
        if name not in z.namelist():
            raise ValueError("missing required entry")
PY
printf x >>"$tmp/first/$name.zip"
if "${check[@]}" --revision "$rev" 2>"$tmp/error"; then exit 1; fi
echo "Reproducible offline package, checksums and signature rejection checks passed"
