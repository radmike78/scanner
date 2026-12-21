# Resolve a reviewed project on an isolated worker

This stage produces a candidate dependency lock or Maven inventory fingerprints and the hashes of the candidate files. It never installs the application, runs lifecycle scripts, publishes packages or authorizes a deployment. A successful solve compares the original graph with the proposed graph for one pinned runtime. It does not establish that a security issue is fixed.

## Prepare an authorized job

Use the exported project review with matching, sanitized source bytes. Have an authorized operator independently check the source fingerprints, package sources, replacement versions, research revision, expiry and lack of unresolved holds. Bind the exact job SHA-256, tenant, project, runtime identities and permitted operation in a separately authenticated record. A digest from the uploader or a browser preview cannot confer this permission.

### Create job.json in the browser

In **Project review**, open **Prepare offline resolution** after a current review without holds. Select the exact material for both graphs. For Python, select the wheel files. For npm, pnpm or Yarn Classic, select the original and candidate tarballs separately. For Maven, select the root of a minimal repository containing only matching POM and JAR pairs, with one directory per group segment and a three-part version. The browser rejects unsupported names, incomplete Maven pairs and oversized material. The browser preparation budgets are 128 MiB of wheels, 22 MiB of combined npm tarballs or 48 MiB of Maven artifacts.

Choose **Prepare private job**. The package files are read locally. Keep the downloaded job private. It contains the original sanitized manifests, the review, and either fingerprints of the selected material or the npm archives themselves. Send the job and its SHA-256 fingerprint to the authorized operator using the approved private transfer channel. This does not stage the job or grant permission to run it. If research is missing, expired or conflicting, the console withholds job creation. Never edit a hold out of an exported review.

### Operator validation

Use one private working directory per job. Create a fresh subdirectory named approved-project. Supply job.json, a UTF-8 JSON object of at most 32 MiB. Unknown top-level properties and duplicate keys are rejected. The three formats share these fields.

| Field | Contents |
|---|---|
| review | Unmodified, current project review JSON object including the research digest, expiry and all edit offsets and hashes |
| files | Map of reviewed logical filenames to standard base64 of each original file, including the lock |

**Python.** Add only pins, a map of approved wheel filenames to lowercase SHA-256 digests for the exact union of both graphs. Include pyproject.toml with requirements.lock, or an existing requirements.in with exactly one hash-pinned requirements.txt or requirements.lock. Optional constraints.txt applies to either layout. Use exact pins or [bounded ranges](pep621.md#raise-a-minimum-within-a-compatibility-range) in the manifest and constraints. Supply the canonical complete hash lock. In requirements.in, pins may appear in any order. Blank lines, tabs and plain ASCII comments are preserved. Separate inline comments from a pin with a space or tab. Options, URLs, variable expansion and line continuations are rejected. The worker supplies only parsed pins to pip. The worker replays both graphs offline with pip. It rejects conflicting or ambiguous inputs and preserves the selected lock filename. Place the wheels in approved-project/wheels. Follow the [static PEP 621 input rules](pep621.md). This dispatch path requires the direct source review. The older projected-pin review remains available separately.

**Maven.** Follow the [Maven reactor guide](java-projects.md). Include approved GAV coordinates and artifact hashes in the approved field and stage only the corresponding verified POM and JAR pairs in repository. The worker uses the configured local Maven Resolver and checks both graphs per module. It never invokes customer plugins. The limit for Maven jobs is 4 MiB.

**Gradle.** For the [Gradle lock import](java-projects.md#build-from-a-separately-resolved-gradle-lock) include the original build declaration, optional version catalog, original lock, exact direct and transitive changes, base64 candidate_lock and the same approved artifact layout as Maven. For the reviewed subset the [isolated offline preparer](java-projects.md#generate-a-lock-with-the-optional-offline-preparer) can regenerate both locks. The candidate worker verifies the external result without invoking Gradle.

**pnpm or Yarn Classic.** Follow the npm archive contract below. Use a single package.json and either pnpm-lock.yaml or yarn.lock in place of package-lock.json, with the [pinned native CLI](node-projects.md#pnpm-and-yarn-classic).

**npm.** Add only original and candidate, arrays of base64-encoded, reviewed package tarballs for the two graphs. Include package.json, package-lock.json and all reviewed workspace manifests in files. Follow the [offline npm graph rules](node-projects.md). The worker accepts the standard public npm tarball URL shape in the generated lock but makes no network requests. The exported lock excludes arbitrary metadata. If a license field is present it must be MIT, ISC, BSD-2-Clause, BSD-3-Clause, Apache-2.0, MPL-2.0, 0BSD, Unlicense, CC0-1.0 or UNLICENSED. Unsupported metadata holds the job without rewriting the lock.

## Run the worker

Use an isolated, non-root Linux environment with libseccomp.so.2, trusted Krino sources and Python 3.11 or newer. Pin Python with pip, Node with standalone npm 11 and its bundled cacache, or Maven 3.9.11 with JDK 21. Provide trusted absolute executable directories on PATH. Give the worker only its own private scratch space and read-only job material. Do not mount credentials, untrusted tool directories, other jobs, host sockets or package-manager configuration. Disable network access outside the process as well. Apply CPU, memory, PID, temporary storage and process-group timeouts. Size scratch for both input staging and native solver work.

The job and wheels must be regular files, without symlinks or hard links, owned by the worker UID or root. Set files to mode 0400 and their directories to 0500 **before** presenting them on a read-only mount. Ensure the worker can read the mount. The working directory is set by the trusted supervisor. Neither the browser nor the uploaded documents choose a filesystem path.

From that working directory, use the digest from the independent job authorization. The following command writes only a new private receipt.

```sh
umask 077
set -C
python3 -IB "$KRINO/scripts/project_resolve.py" "$APPROVED_JOB_SHA256" >resolution.json
```

Require exit status zero before reading output. The worker denies sockets and io_uring with seccomp, checks its filter and limits, reads and verifies the job each time, and checks it again before returning. It has a 110-second wall clock alarm plus individual solver timeouts. A failed run has no usable receipt. Recheck the approved input, permissions, hold status, runtime compatibility, complete original graph and material hashes before authorizing another attempt.

For Node.js and pip, the private JSON receipt includes job_sha256, tool, version, lock, lock_sha256 and files. The regenerated lock is base64-encoded and limited to 96 KiB before encoding. Python additionally enforces its 8 KiB lock budget. Verify the decoded bytes against lock_sha256 and the lock entry in files. Compare every other file hash to the candidate hash in the approved review or the original input hash for unchanged files. Preserve this result in tenant-scoped evidence storage. A lock can disclose package identities. Do not publish it or route it to external providers.

Run `python3 -B scripts/test_project_resolve.py -v` to exercise both local solvers and rejection paths with controlled packages. Native solver tests require the corresponding tools on a non-root Linux host with seccomp.

## Run from Remediation in the local evaluation console

Use one operator-controlled, isolated workstation per evaluation team. The local analyst and reviewer can both read project names, dependency metadata, the approved scope and the resulting lock. Never stage projects from different tenants together. Obtain authorization for these readers and check the source review against the authenticated research index separately. A digest in a JSON document does not authenticate a feed.

Build the optional trial image for this checkout using [the trial setup](../scripts/build_trial_worker.sh) and an approved, preloaded toolchain image. Set TRIAL_ID to the resulting full lowercase image ID. Use the independently approved value of APPROVED_JOB_SHA256. Stop the previous evaluation before provisioning. Work in a private directory with only the reviewed job and its material. For Node.js omit the wheels step. Use a new named volume. A preexisting volume must be investigated before reuse.

```bash
set -euo pipefail
cd approved-project
printf '%s  job.json\n' "$APPROVED_JOB_SHA256" | sha256sum --check
podman volume create --label io.krino.local-evaluation=v1 \
  --label "io.krino.project=$APPROVED_JOB_SHA256" krino-eval-project
mountpoint=$(podman volume inspect --format '{{.Mountpoint}}' krino-eval-project)
podman unshare install -o 70 -g 70 -m 0400 job.json "$mountpoint/job.json"
if test -d wheels; then
  podman unshare install -d -o 70 -g 70 -m 0500 "$mountpoint/wheels"
  podman unshare install -o 70 -g 70 -m 0400 wheels/*.whl "$mountpoint/wheels/"
fi
if test -d repository; then
  test -z "$(find repository ! -type d ! -type f -print -quit)"
  test -z "$(find repository -type f -links +1 -print -quit)"
  podman unshare cp -R --no-dereference repository "$mountpoint/"
  podman unshare chown -R 70:70 "$mountpoint/repository"
  podman unshare find "$mountpoint/repository" -type f -exec chmod 0400 '{}' +
  podman unshare find "$mountpoint/repository" -type d -exec chmod 0500 '{}' +
fi
podman unshare chown 70:70 "$mountpoint"
podman unshare chmod 0500 "$mountpoint"
cd "$KRINO"
./quickstart.sh demo --trial-image "$TRIAL_ID" --project-pin "$APPROVED_JOB_SHA256"
```

The worker volume is private, read-only and non-executable. This opt-in mode has no cluster, package repository or container-manager access. Demo assessments remain synthetic. The lock resolver uses real tools on the preloaded data. A missing, expired, altered or conflicting project cannot start a valid resolution. Omit the project flag for the normal example menu.

1. Sign in as analyst. Open **Remediation → Run a controlled remediation trial**. Select **Approved project**. Compare the job and file fingerprints with the authorized request, then request the trial.
2. A different reviewer signs in separately, verifies the same scope, job and expiry and chooses **Approve dependency resolution** or **Reject**. A request expires in at most ten minutes. Either user may cancel running work.
3. Save the signed record and any generated lock before clearing. Match its fingerprint with the worker log. Run `python3 -IB scripts/verify_exercise.py RECORD --pin OBSERVER_SHA256` and compare any lock digest with `sha256sum`. For Maven inspect each module’s before and after inventory hashes. The temporary key only authenticates this exercise. Successful resolution leaves the candidate on hold.
4. Stop the evaluation before retiring the volume. After saving necessary evidence and obtaining data removal approval, remove **only** the project volume with `podman volume rm krino-eval-project`. Stopping the console does not erase operator data.

For separate approval to assemble a candidate OCI image, see [Build a private application image](project-build.md).
