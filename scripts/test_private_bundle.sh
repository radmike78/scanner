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
cmp "$tmp/first/krino-installer.pyz" "$tmp/second/krino-installer.pyz"
openssl genpkey -algorithm ED25519 -out "$tmp/test.key"
openssl pkey -in "$tmp/test.key" -pubout -out "$tmp/test.pem"
openssl pkeyutl -sign -rawin -inkey "$tmp/test.key" -in "$tmp/first/$name.intoto.json" -out "$tmp/first/$name.intoto.json.sig"
check=(python3 -B scripts/private_bundle.py verify "$tmp/first" --public-key "$tmp/test.pem")
rev=$(git rev-parse HEAD)
"${check[@]}" --revision "$rev"
# Transfer only the signed package to a fresh simulated disconnected site.
# This pin comes from the second reproducible build, never the transport.
pin=$(sha256sum <"$tmp/second/krino-installer.pyz" | cut -d' ' -f1)
mkdir -m 700 "$tmp/export" "$tmp/import"
delivery=(python3 -ISB "$tmp/second/krino-installer.pyz")
trust=(--revision "$rev" --public-key "$tmp/test.pem" --installer-sha256 "$pin")
"${delivery[@]}" export "$tmp/first" "${trust[@]}" --output "$tmp/export"
"${delivery[@]}" import "$tmp/export/delivery-$rev" "${trust[@]}" --output "$tmp/import"
cmp "$tmp/export/delivery-$rev/krino-transfer.json" "$tmp/import/delivery-$rev/krino-transfer.json"
"${delivery[@]}" verify "$tmp/import/delivery-$rev" --revision "$rev" --public-key "$tmp/test.pem"
test ! -e "$tmp/import/current"
stage=(python3 -B scripts/private_bundle.py stage "$tmp/first" --public-key "$tmp/test.pem" --revision "$rev")
"${stage[@]}"
staged="$tmp/first/staged-$rev"
python3 -IB "$staged/scripts/acceptance.py" staged "$staged" --revision "$rev"
mkdir -m 700 "$tmp/install"
activate=(python3 -ISB "$tmp/first/krino-installer.pyz" activate "$tmp/first" --prefix "$tmp/install" --revision "$rev" --public-key "$tmp/test.pem")
"${activate[@]}"
test "$(readlink "$tmp/install/current")" = "release-$rev"
cmp "$tmp/install/current/krino-installer.pyz" "$tmp/first/krino-installer.pyz"
python3 -ISB scripts/testdata/installed_console.py "$tmp/install/current/krino"
if "${activate[@]}" 2>"$tmp/error"; then exit 1; fi
if "${activate[@]}" --expected-current "$(printf 'b%.0s' {1..40})" 2>"$tmp/error"; then exit 1; fi
"${activate[@]}" --expected-current "$rev"
audit=(python3 -ISB "$tmp/first/krino-installer.pyz" verify "$tmp/first" --prefix "$tmp/install" --revision "$rev" --public-key "$tmp/test.pem")
"${audit[@]}"
installed="$tmp/install/release-$rev"
reject_drift() {
  if "${audit[@]}" 2>"$tmp/error"; then exit 1; fi
  if python3 -ISB scripts/acceptance.py staged "$installed" --revision "$rev" 2>"$tmp/error"; then exit 1; fi
}
mkdir "$installed/unlisted"
reject_drift
rmdir "$installed/unlisted"
chmod 750 "$installed"
reject_drift
chmod 700 "$installed"
chmod 600 "$installed/README.txt"
reject_drift
# Replacing both data and local checksums must still fail the external check.
printf x >> "$installed/README.txt"
chmod 600 "$installed/SHA256SUMS"
(cd "$installed" && sed -i "s/^.*  README.txt$/$(sha256sum README.txt)/" SHA256SUMS)
chmod 400 "$installed/README.txt" "$installed/SHA256SUMS"
python3 -ISB scripts/acceptance.py staged "$installed" --revision "$rev"
if "${audit[@]}" 2>"$tmp/error"; then exit 1; fi
if "${activate[@]}" --expected-current "$rev" 2>"$tmp/error"; then exit 1; fi
touch "$tmp/install/current/unauthorized"
if "${activate[@]}" --expected-current "$rev" 2>"$tmp/error"; then exit 1; fi
if python3 -IB scripts/acceptance.py staged "$tmp/install/release-$rev" --revision "$rev" 2>"$tmp/error"; then exit 1; fi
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
