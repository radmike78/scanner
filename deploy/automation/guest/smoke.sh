#!/usr/bin/env bash
# A closed public-input acceptance run. Never accept a target, key or command from CI.
set -euo pipefail
umask 077
distribution=${1:-debian}
[[ $distribution == debian || $distribution == ubuntu ]]
export KRINO_GUEST_TEST_MODE=guest-$distribution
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
    curl --proto '=https' --proto-redir '=https' --fail --silent --show-error --retry 2 --max-time 150 -L "$1" -o "$2"
  }
  if [[ $distribution == ubuntu ]]; then
    fetch https://cloud-images.ubuntu.com/noble/20261215/noble-server-cloudimg-amd64.img disk.qcow2
    security=https://security.ubuntu.com/ubuntu
    fetch "$security/pool/main/w/wget/wget_1.21.4-1ubuntu4.6_amd64.deb" candidate.deb
    sha256sum -c - <<'PINS'
8b30889c4dd7210ebb9a875fb57ea0a678064afcbeea2c73fc921352dacf8757  disk.qcow2
2789f3ed752ecb402b9318b3e94799d87324678b6877ffb8c6d6f098c1fd1694  candidate.deb
PINS
    suite=noble-security
  else
    fetch https://cloud.debian.org/images/cloud/trixie/20261209-2687/debian-13-genericcloud-amd64-20261209-2687.qcow2 disk.qcow2
    security=https://deb.debian.org/debian-security
    fetch "$security/pool/updates/main/s/shadow/passwd_4.17.5-0+deb13u1_amd64.deb" candidate.deb
    sha256sum -c - <<'PINS'
003af4aaabaa9d85652a235b56ee2a15c8cfc2eb8f2c933d4d4223358e7e0bf0  disk.qcow2
35deae8ce611c865bc9fc88120d9e4eaa93e001324a1db8403adfec280ce693b  candidate.deb
PINS
    suite=trixie-security
  fi
  # A mirror can advance between requests. Select only the content-addressed
  # index for this release. The worker verifies the signature before use.
  mirrors=("$security")
  if [[ $distribution == ubuntu ]]; then
    mirrors=(https://archive.ubuntu.com/ubuntu "$security")
  fi
  matched=false
  for mirror in "${mirrors[@]}"; do
    path="$mirror/dists/$suite"
    fetch "$path/InRelease" InRelease || continue
    index=$(awk 'length($1)==64 && $3=="main/binary-amd64/Packages.xz" {print $1}' InRelease)
    [[ $index =~ ^[0-9a-f]{64}$ ]] || continue
    for resource in "by-hash/SHA256/$index" Packages.xz; do
      if fetch "$path/main/binary-amd64/$resource" Packages.xz &&          echo "$index  Packages.xz" | sha256sum --check --status; then
        matched=true
        break 2
      fi
    done
  done
  if [[ $matched != true ]]; then
    echo "No matching release and package index from approved mirrors" >&2
    exit 1
  fi
  # The build and guest provider both require a valid current vendor signature.
  python3 -IB - <<'PY'
from pathlib import Path
import json,hashlib,os
data = {"advisory":"CVE-2026-150246","application":{"expected":1,"max_ms":20000,"name":"orders/v1"},"candidate_version":"1:4.17.5-0+deb13u1","dependencies":"unchanged","disk_sha256":"003af4aaabaa9d85652a235b56ee2a15c8cfc2eb8f2c933d4d4223358e7e0bf0","fix_path":"vendor_patch","initrd_sha256":"e84f0a1a317eeafe246374d21d1c5e73717f5d81867a8dc033b5881c1f03cc1a","installed_version":"1:4.17.4-2+deb13u1","kernel_sha256":"0cba9633bf35e7cd1fa5a779be2187856d597ff7f29a32e1cdb0e22a9b93dc6c","package_name":"passwd","recovery":"restore-original","reference":"DSA-6714-1","repository":"trixie-security","restart":"reboot","service":"systemd-journald.service","stream":"trixie","target":"deb13-lab"}
if os.environ["KRINO_GUEST_TEST_MODE"] == "guest-ubuntu":
    data = {"advisory": "CVE-2021-31879", "application": {"expected": 1, "max_ms": 20000, "name": "orders/v1"}, "candidate_version": "1.21.4-1ubuntu4.6", "dependencies": "unchanged", "disk_sha256": "8b30889c4dd7210ebb9a875fb57ea0a678064afcbeea2c73fc921352dacf8757", "fix_path": "vendor_backport", "initrd_sha256": "0b16dcd0caa974e76c0cf3db6f8a0e94bcc3a68bd2f1f7672b52e249a706800a", "installed_version": "1.21.4-1ubuntu4.5", "kernel_sha256": "83c9ad01c3198d234cdf451e416bb10f969c369b04855be1b5bcf9133b0c13cd", "package_name": "wget", "recovery": "restore-original", "reference": "USN-9811-1", "repository": "noble-security", "restart": "reboot", "service": "systemd-journald.service", "stream": "noble", "target": "noble-lab"}
data["InRelease_sha256"] = hashlib.sha256(Path("InRelease").read_bytes()).hexdigest()
Path("catalog.json").write_text(json.dumps(data, sort_keys=True))
PY
)
podman --remote=false build --no-cache --iidfile "$ctx/id" "$ctx"
export KRINO_GUEST_TEST_IMAGE=$(sed 's/^sha256://' "$ctx/id")
export KRINO_GUEST_TEST_CATALOG=$(sha256sum "$ctx/krino/guest/input/catalog.json" | cut -d' ' -f1)
go test -count=1 -v -timeout=26m -run '^TestApprovedGuestPodman$' ./internal/automation
