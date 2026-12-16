# Rehearse one exact update in a disposable guest

Use a dedicated private Linux lab. The guest runs in QEMU with software
emulation, a temporary copy-on-write disk, no NIC, no shared filesystem,
no management socket and no SSH. A fresh random boot ticket must match
both the emulated machine serial and the response. There are no reusable guest
credentials. The trial can modify only the disposable copy. It cannot update
an existing VM, approve a release or close a finding.

## Qualify an update

See the [independent assessment guide](../../../docs/guest-qualification.md)
for the two public Podman acceptance commands, configurable application
tests, private packet layout and signing procedure. An approved guest catalog
can include `"application":{"name":"orders/v1","expected":1,"max_ms":20000}`
to run the bundled loopback SQLite workload. Include application.py when
staging the guest controller. No customer command is accepted.

## Prepare an approved image

1. Follow the [worker isolation and signing instructions](../README.md).
   Allocate at least two CPUs, 4 GiB free RAM and space for the execution
   image and private log. Require rootless Podman, enforced cgroup v2 limits,
   default seccomp and SELinux where applicable. The guest worker uses UID
   65534, 64 processes, two CPUs, 3 GiB memory, 1200 MiB private scratch and a
   1,350 second container deadline. No KVM device, host socket or bind mount.
2. The dedicated offline execution base needs Python 3.12+, Ansible Core
   2.21.7 and Runner 2.4.3 as in the preflight base, plus QEMU system x86,
   qemu-img, SeaBIOS, genisoimage, sqv and the appropriate archive keyring.
   Local lab versions included QEMU 10.0.13 and SeaBIOS 1.16.3. Review all
   image, package, GPL redistribution and vendor subscription terms privately.
   Do not include credentials, customer disks, production data or unreviewed code.
3. Review the vendor advisory against the installed binary and source package,
   lifecycle, stream, exact version, declared dependencies, maintainer scripts
   and restart impact. Record the evidence in the signed host assessment.
   Prefer a supported in-stream security backport when one is available.
   A version increase or a common package name alone cannot establish a fix.
4. Stage a self-contained, approved amd64 cloud image as
   `/opt/krino/guest/input/disk.qcow2` inside the base. Require a standalone
   disk at most 8 GiB virtual, no external data files, approved Linux
   kernel and initrd extracted from that exact disk as `kernel` and `initrd`,
   NoCloud support, Python 3, systemd, logger, journald and /etc/login.defs.
   Exclude kernel and boot chain updates. The worker boots the pinned kernel
   directly. Supply only the files listed here under input, readable by the
   non-root worker. Keep this directory and all role files immutable.
5. Place the reviewed package, archive inputs and exact UTF-8 `catalog.json`
   alongside the disk. Have the independent approver check every digest
   against trusted sources. The signed permit pins the catalog and the
   full execution image. Never refresh these bytes inside the worker.

For Debian 13 use root /dev/vda1, the archive's trixie security automatic
keyring and a matching set of `InRelease`, `main/binary-amd64/Packages.xz`
(saved as `Packages.xz`) and `candidate.deb` from debian-security. Check
the signature, Date and Valid-Until, index digest, package digest and
metadata before dispatch. The worker repeats these checks with sqv and
rejects a snapshot with less than 25 minutes left. It simulates the
transaction with all repository lists disabled. Only one local file can
be installed and no other package can change. Use this catalog shape,
replacing placeholders with actual approved values.

```json
{
  "target":"deb13-lab","stream":"trixie","repository":"trixie-security",
  "disk_sha256":"<disk>","kernel_sha256":"<kernel>","initrd_sha256":"<initrd>",
  "InRelease_sha256":"<signed metadata>",
  "package_name":"passwd","installed_version":"1:4.17.4-2+deb13u1",
  "candidate_version":"1:4.17.5-0+deb13u1","reference":"DSA-6714-1",
  "advisory":"CVE-2026-150246","fix_path":"vendor_patch",
  "dependencies":"unchanged","service":"systemd-journald.service",
  "restart":"reboot","recovery":"restore-original"
}
```

This historical example used Debian genericcloud amd64 build 20261209-2687.
The lab checked the official SHA512SUMS over HTTPS. There was no detached
cloud checksum signature available. Archive signature verification applies
to the package update. [DSA-6714-1](https://security-tracker.debian.org/tracker/DSA-6714-1)
covers source package shadow. Updating one binary does not establish that all
affected binaries were fixed. Do not reuse expired metadata.

**Additional profiles awaiting live validation**

- Ubuntu 24.04 uses noble, noble-security, USN references, /dev/vda1 and
  the administrator-approved ubuntu-archive-keyring.gpg under /usr/share/keyrings.
  The worker applies a 48-hour cap even when Ubuntu omits Valid-Until.
- EL9 uses DNF 4 and Python rpm/dnf bindings, a trusted baseline RPM keyring
  and exactly one approved x86_64 BaseOS RPM. Set scope to rpm, linux/amd64,
  el9-baseos and one of rhel-9, rocky-9 or almalinux-9. Use the corresponding
  RHSA-, RLSA- or ALSA- reference and repository named by appending
  `-baseos` to the distribution. Require an entitled source where applicable.
  Set the profile to `dnf-guest/v1`. Use `candidate.rpm` and replace
  InRelease_sha256 with rpm_sha256, key (RPM-GPG-KEY-* filename in
  /etc/pki/rpm-gpg), key_sha256, root_uuid and UTC issued_at and expires_at
  for the offline catalog, maximum seven days. The approver verifies
  repository and errata provenance offline. The guest checks the package
  with the pinned key in a separate RPM database, resolves against installed
  packages only and requires exactly one replacement with no dependency
  changes. No online repository discovery or automatic advisory selection.

## Submit one lab order

Build the offline overlay with [Ansible Builder](../README.md#prepare-the-environment).
Independently verify the resulting local image ID and preserve the private
per-tenant reservation ledger across image rotations. Use the same signed,
complete single-target host snapshot, coverage, inventory, separate producer
and approver, and permit fields as [preflight](../README.md#supply-a-one-use-permit).
Use schema `krino.guest-lab/v1`, at least 24 minutes remaining, expiry strictly
before the recorded maintenance window and coverage expiry, a fresh random
nonce, the exact package versions and this additional plan.

```json
{
  "scope":{"ecosystem":"deb","distribution":"debian-13","platform":"linux/amd64","stream":"trixie"},
  "advisories":{"CVE-2026-150246":"DSA-6714-1"},
  "restart":"reboot","recovery":"restore-original","test_profile":"apt-guest/v1",
  "repository":"trixie-security","catalog_sha256":"<catalog>",
  "guest":{"disk_sha256":"<disk>","dependencies":"unchanged",
           "service":"systemd-journald.service","fix_path":"vendor_patch"}
}
```

For fleet review, expand **Request a lab review** on the campaign in the
[private dashboard](../../../docs/software-assurance.md#monitor-a-fleet).
Include its object as optional `plan.guest.fleet` before signing. The reference binds
the job, campaign, application and exact artifact digest. The inventory
binds a separate guest ID. The approver must verify the digest belongs to
the guest and package under review. Never use a host label as a digest. A partial
fleet inventory cannot replace the required host assessment.

```sh
umask 077
krino package-lab --state "$PRIVATE_STATE" >"$REVIEW/receipt.json"
```

Check the exit code. Require guest_rehearsed and all eight checks. Compare
inventory, transaction and configuration hashes, distinct boot IDs, restart,
journal write/read and restoration results. A new overlay from the unchanged
base must reproduce the baseline. This validates a disposable reset only.
It does not validate live snapshots, application data recovery or downgrades.
Quarantine a failure or interruption including a reservation without a result.
Reconcile Podman termination, retain evidence, and require fresh approval.
Never delete the nonce or resume against an uncertain disk.

On a separate evidence workstation, inspect the exact receipt, permit and
operator records. With a private offline Cosign P-256 key and an approved
offline signing config, sign the receipt as a historical observation only.
Use a distinct reviewer from the fleet inventory signer. Do not provide
signing keys to an execution worker. Keep all files private.

```sh
cosign sign-blob --key "$REVIEW_KEY" --signing-config "$OFFLINE_CONFIG" \
  --bundle "$REVIEW/receipt.bundle" --yes "$REVIEW/receipt.json"
krino-platform software-fleet-report --config "$READER" --plan "$PLAN" \
  --key "$FLEET_PUB" --key-sha256 "$FLEET_PIN" --dashboard \
  --trial-dir "$REVIEW" --trial-key-sha256 "$REVIEW_PIN" > "$REVIEW/fleet.html"
```

Provide reviewer.pem and its independently obtained SPKI SHA-256. The static
dashboard joins one signed result to the exact tenant, job, application,
campaign, asset, advisory and package change. Use the separate qualification profile to compare independent host reports and test results. Live monitoring, automatic routing, independent live rescanning and fleet closure remain open. A receipt grants no access.

## Validation commands

Run `go test ./internal/automation ./internal/child ./cmd/krino-platform`
and `python3 -B -m unittest scripts.test_guest`. For archive tamper checks,
stage a private copy of this directory with the approved Debian snapshot
in its input subdirectory and run `python3 -IB test_inputs.py -v` there.
This test never boots a VM. For the actual trial use the separately
authorized package-lab command above. Exercise a second isolated test
build with an intentionally unavailable journal health marker after
restart. Require a new permit, a quarantined receipt and successful
baseline recovery. Keep fault injection out of the shipping playbook.
