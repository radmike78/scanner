#!/usr/bin/env bash
# Only approved public distribution fixtures. A dedicated disposable runner is mandatory.
set -euo pipefail
umask 077
test "$(id -u)" != 0
test "$(podman --remote=false info --format '{{.Host.Security.Rootless}}')" = true
test "$(uname -m)" = x86_64
root=${RUNNER_TEMP:?}/image-lab
mkdir -m700 "$root" "$root/source" "$root/evaluation" "$root/public"
CGO_ENABLED=0 go build -trimpath -buildvcs=false -o "$root/source/probe" ./deploy/automation/image/probe
cd deploy/automation/image
here=$PWD
fetch() { curl --proto '=https' --proto-redir '=https' -fsSL --max-time 150 --retry 2 "$1" -o "$2"; }
(
 cd "$root"
 fetch https://github.com/anchore/syft/releases/download/v1.57.2/syft_1.57.2_linux_amd64.tar.gz syft.tar.gz
 fetch https://github.com/sigstore/cosign/releases/download/v3.1.6/cosign-linux-amd64 cosign
 sha256sum -c - <<'PIN'
ad92bd3ec1b94a3df01d4d0aec199afa9c42b72e86da436ff5f837914d32706b  syft.tar.gz
318a99ade4156a0c4113aa983b46c0a0830fa7896a096c63121ee47b610a94c6  cosign
PIN
 tar -xzf syft.tar.gz syft
 chmod 500 cosign syft
 cd source
 fetch https://ftp-master.debian.org/keys/archive-key-13-security.asc debian.asc
 fetch https://ftp-master.debian.org/keys/archive-key-12-security.asc bookworm.asc
 url=https://deb.debian.org/debian-security/dists/trixie-security
 fetch "$url/InRelease" InRelease
 index=$(awk 'length($1)==64 && $3=="main/binary-amd64/Packages.xz" {print $1}' InRelease)
 [[ $index =~ ^[0-9a-f]{64}$ ]]
 fetch "$url/main/binary-amd64/by-hash/SHA256/$index" Packages.xz
 fetch https://deb.debian.org/debian-security/pool/updates/main/s/shadow/passwd_4.17.5-0+deb13u1_amd64.deb candidate.deb
 fetch https://files.pythonhosted.org/packages/5b/11/1e78951465b4a225519b8c3ad29769c49e0d8d157a070f681d5b6d64737f/certifi-2024.6.2-py3-none-any.whl certifi-2024.6.2-py3-none-any.whl
 fetch https://files.pythonhosted.org/packages/6d/39/5eec3296860b94ac20bb8ed807725b88f6adfab3f343df592afd975f5f86/certifi-2026.11.20-py3-none-any.whl certifi-2026.11.20-py3-none-any.whl
)
python3 -B demo.py "$root/source"
while read -r ref; do
 podman --remote=false pull --platform linux/amd64 "$ref"
done < <(python3 -B -c 'from provider import BASES, reference; print(*map(reference,BASES),sep="\n")')
openssl genpkey -algorithm ED25519 -out "$root/test.key"
openssl pkey -in "$root/test.key" -pubout -out "$root/source/authority.pem"
openssl pkeyutl -sign -inkey "$root/test.key" -rawin -in "$root/source/plan.json" -out "$root/source/plan.sig"
rm -- "$root/test.key"
pin=$(sha256sum "$root/source/authority.pem" | cut -d' ' -f1)
cmd=(python3 -B "$here/worker.py" "$root/evaluation" "$root/source" "$pin" evaluation "$root/syft")
if [[ -n "${KRINO_LAB_RUNNER:-}" ]]; then
 timeout --kill-after=15 1200 env -i HOME="$HOME" PATH="$KRINO_LAB_RUNNER/bin:/usr/bin:/bin" \
   XDG_RUNTIME_DIR="${XDG_RUNTIME_DIR:?}" DBUS_SESSION_BUS_ADDRESS="${DBUS_SESSION_BUS_ADDRESS:-unix:path=$XDG_RUNTIME_DIR/bus}" \
   "$KRINO_LAB_RUNNER/bin/python" -IB "$here/orchestrate.py" "$root" "$pin"
 for r in "$root"/evaluation/*/state.json; do cat "$r"; echo; done
 cat "$root"/evaluation/*.metrics
 echo
else
 timeout --kill-after=15 1200 "${cmd[@]}"
fi
python3 -B demo.py "$root/source" "$root/evaluation"
if "${cmd[@]}" 2>"$root/replay"; then exit 1; fi
grep -q FileExistsError "$root/replay"
echo 'Rejected replay and recovered original after application failure'
