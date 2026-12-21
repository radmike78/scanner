# Verify a private evaluation

This is a Linux amd64 source evaluation. Public redistribution, customer data, production changes and automatic publication are outside this exercise. The interactive register and release gates remain separate.

## Before installation

1. Compare the outer checksum with the value received over a trusted channel. Review the separate verification commands before running them. Keep the package in a private directory. A disposable development signature identifies the supplied bytes. It provides no independent product approval.
2. Use a dedicated unprivileged [Fedora Workstation](evaluation-readiness.md#fedora-workstation) or [Ubuntu 24.04](evaluation-readiness.md#ubuntu-2404) account with delegated cgroup v2, Git, tar, Python 3.11+, OpenSSL 3, Podman 4.9+ and a current Chromium browser. Allow two CPUs, 4 GiB memory and at least 4 GiB free for the demo. Check the additional worker requirements in [approved images](approved-images.md).
3. In a verified delivery, use `sh start.sh --verify-only` first. Use `sh start.sh --review` for the saved observations or `sh start.sh --demo` for a new local installation. The single-revision checkout has no remote or parent history. Keep a separate normal Git clone for development. The launcher builds from committed source. It needs approved dependency sources and base images, or separately prepared [offline service media](offline-console.md).
4. Check `./quickstart.sh status` in the checkout. Sign in locally with the generated key. Open **System health** and confirm the worker connection. Verify that the sample home is labeled. Open **New assessment**, review a sample, and check History. Demo data does not establish live coverage.

## On the target workstation

* **Live images.** Follow [approved images](approved-images.md) to inspect the operator directory, independently match the policy and media fingerprints, install and start live mode. Check the feed basis, expiration and available engines. Compare one approved platform manifest against a publisher-supplied digest. In **Scan approved images**, enter it under **Find by manifest digest**. Try a different, unapproved digest first. It must stop before submission. With the correct digest, select each available engine individually, then together and sequentially. Capture the reports and inventory. A missing engine must remain a gap. Verify cancellation on a delayed assessment.
* **Registry and Kubernetes.** Use [registry transfers](approved-images.md#transfer-an-authorized-package-image) with separate discovery and acquisition credentials. Select the repository and tag, compare the resolved digest and check the saved association after scanning. Import a sanitized Pod export from the same test namespace. A running image shortcut must name the observed digest and platform. A local scan does not refresh a cluster or update registry provenance.
* **Repair.** Use [project review](project-review.md) and [private builds](project-build.md) with approved offline inputs and separate requester and reviewer profiles. Verify the source hashes, proposed changes, graph and worker identity. Compare independent inventories, repeat the transaction with a deliberate mismatch and confirm the quarantine decision. Use the approved image pair with the same pinned scanner versions and feeds, then repeat the original. Check new findings, conflicts and incomplete coverage. Keep the candidate held. Replaying original bytes cannot establish stateful service recovery.
* **Recovery.** Use [evaluation recovery](evaluation-recovery.md) before changing versions. Rehearse the restore with an isolated account. Compare evidence and roles, then use `./quickstart.sh stop`. Keep private media and receipts outside the checkout. Confirm backups before any reset or uninstall.

## Reproduce the build inventory

From the clean trusted checkout use the pinned Go toolchain on Linux amd64. Prepare a verified module cache in advance. Provide new output paths outside the repository.

```sh
python3 -IB scripts/evaluation_sbom.py ../audit
python3 -B scripts/evaluation_source.py ../checkout.pack
```

The inventory tool disables Go network resolution, checks module cache integrity and builds all ten Linux amd64 commands under cmd in temporary storage. These include the CI recorder, comparison, trial, integrity and recovery tools. The collection fails if a new command has no inventory entry or if the integrity helper starts linking external modules. It validates Go build metadata against the clean revision and go.sum. The combined CycloneDX document contains linked module relationships per executable. The manifest of notice files uses SHA-256. Keep the full license texts with the audit. A changed checkout, substituted module or missing license stops the process. Discard incomplete output directories.

The pack tool writes one commit and reachable tree objects. It excludes prior revisions and rejects submodules and symbolic links. It does not sign or publish anything. Verify the delivery and Git object integrity before using any checkout.

## Redistribution review

Krino includes its Apache 2.0 license and a lib/pq notice. Preserve copyrights, license texts, attributions, any applicable NOTICE and patent terms, and identify modified files when redistributing derivatives. The linked module set includes Apache, MIT and BSD-style terms. Some modules contain separately licensed code. Inspect nested notices, including compression implementations, YAML, JSON and Kubernetes forks. Documentation may have different terms from compiled code.

The build inventory does not cover the operating system, PostgreSQL base image, compiler image, external scanner programs, feeds, authorized project packages, external builder images or owner-installed utilities. Re-inventory exact final images and artifacts before redistributing them. Check upstream software and data rights, source obligations, marks, bundled examples and private evidence separately. No permission to redistribute third-party material or trademark clearance is inferred from a successful build.
