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
