# Review a Linux container change

In the local analyst console open **Review a change**, select **Linux · container recipe**, then choose one sanitized Containerfile or Dockerfile. Enter each binary package name, the exact version in the source and a reviewed replacement. Use **FROM** with two full `sha256:` digests for a base change. That change preserves the registry and repository. Confirm permission to share the files, select **Review changes**, expand **Source changes** and save the review JSON. The preview does not contact a registry, run the recipe, approve a target or start a build.

## Example for an EL9 backport

This illustrative recipe uses a synthetic digest and example versions. It conveys no vendor support or entitlement.

```Dockerfile
FROM registry.access.redhat.com/ubi9/ubi-minimal@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
RUN microdnf install -y openssl-libs-1:3.0.7-27.el9_3.0 zlib-1.2.11-40.el9
USER 1001:1001
```

Enter `openssl-libs`, `1:3.0.7-27.el9_3.0` and `1:3.0.7-27.el9_3.1`. The review changes the release while preserving the epoch, upstream version, zlib constraint and user. Krino uses distribution ordering. It never selects a new upstream release from a version number alone. Use the [signed repair review](repair-plans.md) for applicability and support. With an already fixed vendor backport, retain the existing version and disposition.

## Supported source

Use a fully qualified digest-pinned FROM without a tag, alone or followed by one literal RUN line with space-separated exact pins. An optional literal USER may follow the transaction. All direct constraints stay together for the native package manager.

| Environment | RUN instruction after the keyword |
|---|---|
| RHEL 9 and UBI 9 | `dnf install -y NAME-[EPOCH:]VERSION-RELEASE`, `dnf upgrade -y …` or `microdnf install -y …` with an EL9 release |
| Debian and Ubuntu | `apt-get update && apt-get install -y --no-install-recommends NAME=VERSION` |
| Alpine | `apk add --no-cache NAME=VERSION-rN` |

Up to 128 exact pins, 32 console changes and 128 KiB per Linux input are supported. Duplicate names, unrecognized arguments, substitutions, arbitrary scripts, multiple stages, mutable bases, cross-release RPM targets and downgrades are rejected. Keep the original recipe intact. Do not remove application steps to fit this format. Use manual review for more complex builds. Version syntax cannot determine whether an image provides the named package manager.

## Check an externally authorized transaction

Compare actual exported inventories by selecting the original recipe with **before.tsv** and **after.tsv** and entering the same changes. Each file starts with `recipe_sha256`, a tab, the lowercase SHA-256 of that phase's exact recipe bytes and LF. Append the complete installed package [query export](collection.md#extracted-disks-and-rpm-inventory), one row per name, LF terminated. Use the exact RPM query format with an explicit epoch, or the four-column dpkg format. Reject partial or interrupted exports. The query formats are shown below in that order.

```text
%{NAME}:%{ARCH}\t%{EPOCHNUM}:%{VERSION}-%{RELEASE}\n
${Package}:${Architecture}\t${Version}\t${db:Status-Status}\t${db:Status-Eflag}\n
```

Alternatively add only **linux-transaction.json** alongside the recipe. This normalized representation also supports APK. Set `manager` to apt, apk, dnf or microdnf. Supply `source_sha256` and `candidate_sha256` using the same recipe digest convention. Each of `original` and `result` maps binary names to two-element arrays containing the exact version and architecture. Preserve epochs. No authorization, signer identity or security conclusion is accepted from this document.

The comparison requires a recipe with package constraints. It checks up to 2,048 names. It rejects missing pins, added or removed packages, architecture drift and unexpected transitive changes. A changed base can legitimately alter many packages. In that case hold the change for a separate full inventory review. A matching count covers only submitted rows. The caller must establish completeness, image and platform bindings, authorization and independent integrity separately.

## Build and recovery boundaries

Use an isolated approved builder with immutable base and signed repository metadata. Resolve the complete native transaction against the authorized mirror. Validate binary signatures, architecture, package origin, source RPM, advisory and stream, including any superseding fixes. UBI content and entitled RHEL content may differ. Keep credentials and entitlement files outside the image. The console preview grants no package, repository or build permissions.

Compare SBOMs and runtime configuration with the original, exercise affected service transactions after restart and reassess both manifests with current approved intelligence. Quarantine on unexplained drift, a failed application check or new unacceptable risk. Use separate recovery approval to restore the prior digest and reassess any returned exposure. See [image qualification](image-qualification.md) for existing controlled builds. The new EL9 and UBI path covers source review and comparison of supplied inventories. Native DNF solving, entitled content and candidate execution on EL9 require separate provisioned environments.

Run `go test -count=1 -run '^TestLinux' ./pkg/plan` for controlled engineering checks.

## Check the EL9 package solution offline

For an approved, existing x86-64 RHEL 9 or UBI 9 installation, a worker operator can check whether the requested security updates solve together. This step uses the DNF 4 Python API even for a microdnf recipe. It has no installation path. It never runs the recipe or package scripts, imports keys into the system database, downloads packages or lifts the hold on a preview. There is no browser dispatch to this worker.

1. Save a review of **Containerfile** alone. Choose package changes only. Bind both that review and the installed application image digest to the authorized tenant. The application digest and the FROM digest serve different purposes.
2. On a trusted system check subscription and redistribution rights, Red Hat key fingerprints, repository signatures and freshness, approved product stream and RHSA applicability. Resolve superseding advisories there. Record the original repository evidence and how the subset below was selected. Never copy subscription credentials into the worker.
3. Mount the following exact files under `/input` on immutable, read-only media. Exclude extra files, symlinks and host mounts. Supply only the frozen package database from the original installation, never a mounted application root.
4. Have the authorization controller review and pin a job for this input set. It must authenticate the operator and approval, check the approved image-to-RPMDB association, protect against replay and supply the lowercase SHA-256 of the **exact job bytes** from a separate trusted channel. A hash provided by the job author cannot confer permission.

| File | Contents |
|---|---|
| `review.json`, `Containerfile` | Saved review and corresponding unmodified recipe, at most 128 KiB each |
| `baseline/var/lib/rpm/rpmdb.sqlite` | Frozen standalone RPMDB without journal dependencies, at most 128 MiB. Match the worker's `rpm --eval '%{_dbpath}'`, using `baseline/usr/lib/sysimage/rpm` if configured there |
| `vendor.asc` | Approved Red Hat package verification key, at most 128 KiB |
| `updateinfo.xml` | Authenticated security update subset, at most 1 MiB |
| `0.rpm`, `1.rpm`, … | One signed replacement per changed binary in ascending ASCII name order, at most 128 MiB each and 256 MiB total |

Use UTF-8 unnamespaced `updates/update` records of type `security` with an `id` and `pkglist/collection/package` elements. Preserve name, epoch, version, release, arch, source RPM in `src` and the `sum` child with type `sha256`. Reject ambiguous binary matches. If required fields are absent, hold the review. A normalized subset needs its own authenticated binding to the source evidence.

Use the `scope()` example in [the tests](../scripts/test_linux_resolve.py) as the field reference for a JSON job up to 32 KiB. Replace all synthetic values and hashes. Use schema `krino.el9-resolution/v1`, `tenant`, platform `linux/amd64`, family `ubi9` or `rhel9`, `baseline` as the original application digest with `sha256:` prefix, UTC `issued` and `expires` ending in Z within 24 hours, `advisories` mapping each changed binary to an RHSA identifier, and `hashes` mapping each filename above by basename to lowercase SHA-256 hex.

Run once in a disposable non-root offline worker with trusted EL9 Python 3.9+, python3-dnf, python3-rpm, rpm, rpmkeys and libseccomp. Pin the worker and code, drop capabilities, disable external networking and provide no secrets or runtime sockets. Use private bounded scratch, cgroup memory and process limits and a controller timeout. Start with 512 MiB scratch, 1 GiB memory, 32 processes and two minutes as unmeasured development budgets. The helper further denies socket creation and limits CPU time and individual file writes. Fail closed on exhaustion.

```sh
umask 077
set -C
env -i PATH=/usr/bin HOME=/tmp LC_ALL=C /usr/bin/python3 -IB scripts/linux_resolve.py \
  "$APPROVED_JOB_SHA256" < job.json > resolution.json
```

Accept output for review only after a zero exit and matching job digest. Retain the controller's signed input bindings alongside the result. The worker replays edits and verifies RPM signatures in an ephemeral keyring, checks each advisory build, verifies installed constraints and rejects any unplanned DNF additions, removals or architecture changes. The `resolution_only` record covers the local DNF solution with weak dependencies disabled. It cannot establish vendor applicability, the final microdnf transaction, application health or vulnerability closure. Compare the actual rebuilt inventory separately using the procedure above.

`python3 -B scripts/test_linux_resolve.py` checks decision boundaries using synthetic inputs. Native solver execution on entitled media remains unqualified.

### Connect a reviewed EL9 solution to image-only construction

A successful current resolver record now includes the tenant, platform, family, approval window and per-binary architectures from DNF alongside the existing job, recipe and advisory evidence. To keep the application layers intact while changing a compatible vendor base, submit the exact solver output under a [separately authorized rebase profile](image-only.md#use-an-independently-pinned-worker-profile). The worker checks the approved replacement inventories against the solver decision. It does not install RPMs into a customer image or execute package scripts. Never treat the solution as authority to fetch, distribute or deploy vendor content.

## Check an APT solution offline

A controller can submit an exact **Debian 12 or 13** or **Ubuntu 22.04 or 24.04** security upgrade for offline simulation on Linux amd64. The worker accepts one architecture per package name, either amd64 or all. It checks every installed direct pin, then uses native APT to solve the reviewed upgrades together. No package or application code runs. No repository access, downloads, package installation or build permission is granted.

1. Save the Linux review of a **Containerfile** with the supported APT line. Select 1–32 upgrades without changing the base. Check each distribution security notice, release, repository origin, signed InRelease or Release metadata, freshness, Packages index and package SHA-256 on a trusted system. Preserve this chain of evidence. The resolver relies on the controller for these checks and for authenticating the association between the frozen status file and the original application manifest.
2. Mount only the following immutable files on a read-only volume at `/input`. Use the original `Containerfile` and `review.json` (128 KiB each), `status` from the installed image's /var/lib/dpkg/status (16 MiB, at most 2,048 records) and `0.deb`, `1.deb` and so on in ascending binary name order (128 MiB each and 256 MiB total). No auxiliary files, mounted root filesystem, links or credentials. Use a clean installed database without pending operations, duplicate names, held packages or configuration remnants. Unsupported version syntax requires manual review.
3. Prepare a separately authenticated job of at most 32 KiB. Use the [example fields](../scripts/test_apt_resolve.py) with schema `krino.apt-resolution/v1`, tenant, platform `linux/amd64`, family `debian` or `ubuntu`, release as a string, baseline application manifest digest prefixed with `sha256:`, UTC issued and expires ending in Z no more than 24 hours apart, advisories mapping changed names to DSA or USN identifiers such as `DSA-1234-1` or `USN-1234-1`, and hashes mapping each input filename to its lowercase SHA-256. Replace all example data. Supply the approved digest of the exact job bytes independently and enforce one-use authorization at the controller.
4. Run as a non-root user in a disposable pinned matching distribution worker with APT 2 or 3, dpkg, Python 3.9+ and libseccomp. Include `apt_resolve.py`, `linux_resolve.py` and `node_isolation.py` in the trusted scripts directory. Drop capabilities and disable networking. Provide no host sockets. Apply external CPU, memory, process, scratch and wall time limits as for the EL9 trial. Use a private empty temporary directory. Keep the immutable inputs mounted until exit.

```sh
umask 077
set -C
env -i PATH=/usr/bin HOME=/tmp LC_ALL=C /usr/bin/python3 -IB scripts/apt_resolve.py \
  "$APPROVED_JOB_SHA256" < job.json > resolution.json
```

The worker isolates APT configuration, lists and cache, disables its dpkg installation backend and runs only a no-download simulation. It requires the exact install and configure lines for each approved upgrade. Unexpected output, native warnings, extra changes, an unmet dependency, missing direct constraints or an altered epoch fail closed. Check the exit status, job digest and controller evidence before retaining the `resolution_only` record. An unsupported native output format requires review.

To bind this evidence to a [held OCI rebase](image-only.md#use-an-independently-pinned-worker-profile), pin the exact result in the separately approved profile. The worker compares the original base and application with the solver's complete installed package projection. This projection is SHA-256 over ASCII records sorted by binary name, each consisting of name, tab, exact version, tab, architecture and LF. The rebase still requires a separately approved replacement image. The comparison cannot verify installed file content, package scripts, runtime health or vulnerability closure.

Use `python3 -B scripts/test_apt_resolve.py -v` to check claims and run the isolated native simulation with synthetic metadata on a non-root Linux amd64 worker. The native case requires APT and dpkg. Use `go test ./pkg/rebase -run TestBuildOCIAPTResolution` to verify construction, held status and rejection of drift.
