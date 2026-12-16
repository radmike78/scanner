#!/usr/bin/env bash
# A closed public-input acceptance run. Never accept a target, key or command from CI.
set -euo pipefail
umask 077
test "$(id -u)" != 0
test "$(podman --remote=false info --format '{{.Host.Security.Rootless}}')" = true
ctx=$(mktemp -d)
trap 'rm -rf -- "$ctx"' EXIT
a=deploy/automation
mkdir -p "$ctx/krino/guest/input" "$ctx/krino/project"
cp "$a"/guest/Containerfile.ci "$ctx/Containerfile"
cp "$a"/lab/requirements.txt "$ctx/"
cp "$a"/guest/{controller,guest,application,test_inputs}.py "$ctx/krino/guest/"
cp "$a"/project/guest.yml "$ctx/krino/project/"
cp "$a"/runner.py "$ctx/krino/"
(
  cd "$ctx/krino/guest/input"
  fetch() {
    curl --proto '=https' --fail --silent --show-error --retry 2 --max-time 150 -L "$1" -o "$2"
  }
  fetch https://cloud.debian.org/images/cloud/trixie/20261209-2687/debian-13-genericcloud-amd64-20261209-2687.qcow2 disk.qcow2
  security=https://deb.debian.org/debian-security
  fetch "$security/pool/updates/main/s/shadow/passwd_4.17.5-0+deb13u1_amd64.deb" candidate.deb
  sha256sum -c - <<'PINS'
003af4aaabaa9d85652a235b56ee2a15c8cfc2eb8f2c933d4d4223358e7e0bf0  disk.qcow2
35deae8ce611c865bc9fc88120d9e4eaa93e001324a1db8403adfec280ce693b  candidate.deb
PINS
  fetch "$security/dists/trixie-security/InRelease" InRelease
  fetch "$security/dists/trixie-security/main/binary-amd64/Packages.xz" Packages.xz
  # The build and guest provider both require a valid current vendor signature.
  python3 -IB - <<'PY'
from pathlib import Path
import json,hashlib
data = {"advisory":"CVE-2026-150246","application":{"expected":1,"max_ms":20000,"name":"orders/v1"},"candidate_version":"1:4.17.5-0+deb13u1","dependencies":"unchanged","disk_sha256":"003af4aaabaa9d85652a235b56ee2a15c8cfc2eb8f2c933d4d4223358e7e0bf0","fix_path":"vendor_patch","initrd_sha256":"e84f0a1a317eeafe246374d21d1c5e73717f5d81867a8dc033b5881c1f03cc1a","installed_version":"1:4.17.4-2+deb13u1","kernel_sha256":"0cba9633bf35e7cd1fa5a779be2187856d597ff7f29a32e1cdb0e22a9b93dc6c","package_name":"passwd","recovery":"restore-original","reference":"DSA-6714-1","repository":"trixie-security","restart":"reboot","service":"systemd-journald.service","stream":"trixie","target":"deb13-lab"}
data["InRelease_sha256"] = hashlib.sha256(Path("InRelease").read_bytes()).hexdigest()
Path("catalog.json").write_text(json.dumps(data, sort_keys=True))
PY
)
podman --remote=false build --no-cache --iidfile "$ctx/id" "$ctx"
export KRINO_GUEST_TEST_IMAGE=$(sed 's/^sha256://' "$ctx/id")
export KRINO_GUEST_TEST_CATALOG=$(sha256sum "$ctx/krino/guest/input/catalog.json" | cut -d' ' -f1)
go test -count=1 -v -timeout=26m -run '^TestDebianGuestPodman$' ./internal/automation
