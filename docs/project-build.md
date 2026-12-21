# Build a private application image

Use this optional evaluation profile to turn a reviewed dependency change into an OCI archive. The console has separate request and approval roles. Only the isolated worker receives source and dependency bytes. The resulting image stays in private storage pending application and security tests.

## Prepare the build

1. Use a disposable workstation with rootless Podman. Prepare the approved toolchain image and worker following [application trials](application-trials.md). Use the worker from this exact checkout. Confirm JDK 21 with compiler and jdeps modules for Java, npm 11 with Node for JavaScript, and pip, Python 3 and libseccomp for Python. Use only compatible, reviewed packages and runtimes.
2. Select a project in **Project review**. Review the proposed edits and [prepare the private job](project-resolve.md). Leave that panel open. The authorized project job supplies the manifests, lock and dependency material. The source archive supplies only the application code.
3. To use an approved local checkout, open **Prepare a candidate build → Use a local source folder**. Choose the project root. Review the paths, check the source files needed at runtime and choose **Save and use source.tar**. This creates the archive locally and attaches those same bytes to the form. Stage the downloaded file. Changing the selection invalidates it. Use an approved clean directory without links, secrets or generated code. Browser directory selection cannot establish Git provenance. Check the revision and archive fingerprint separately.

   The folder picker reads names first and packages only checked Python, Java or JavaScript source. It omits hidden paths, vendor and dependency trees, common build outputs and caches. It handles up to 10,000 entries before filtering. If the browser cannot select a directory or your layout needs different exclusions, use **Source tar** instead.

   To prepare that archive from a specific approved Git commit, export only the reviewed source paths. For example, use the first command below for a small Python service at a pinned commit, or the second from a sanitized local directory. Keep the output outside that directory. The operator must check the tree, file list, provenance, licensing, absence of secrets and the digest of the transferred bytes. Exclude Git filters and export substitutions. Never run a customer build script to prepare this archive.

```sh
git archive --format=tar "$REVIEWED_COMMIT" -- src/app.py src/catalog.py > ../source.tar
tar --format=ustar -cf ../source.tar src/app.py src/catalog.py
```

The worker reads relative regular files from uncompressed tar without filesystem extraction. Use at most 512 source files of at most 1 MiB each, 4 MiB of content and 5 MiB for the archive. Avoid hidden paths, links, devices, duplicate names and embedded archives. Use one language per request. See [Python and npm](dependency-build.md), [Java](java-build.md) and the [OCI runtime contract](oci-assembly.md) for supported layouts. No build from an arbitrary Dockerfile, plugin, lifecycle hook or shell command is authorized here.

4. In **Prepare a candidate build**, select source.tar and the approved runtime.tar. Enter the trusted platform manifest digest for the runtime and the entry file or Java main class. For an image repair enter the approved **original application manifest digest** as well. Use the specific platform manifest from the original scan, not the runtime base, tag or multi-architecture index. Verify the source checkout and dependency manifests correspond to that image using your build provenance. Omitting this field creates a source-only request. Choose **Save build request**. The browser computes fingerprints locally and saves build.json. The file picker does no remote upload. An accepted request format alone does not prove the archive is usable.

   Before saving, you can open **Build limits and archive checks**. Supply either or both expected tar SHA-256 values from an independent source, using 64 lowercase hexadecimal digits. A mismatch blocks the download. The runtime tar hash covers the entire archive. The base manifest digest identifies the platform image inside it.

   By default the build expires with the research review. To shorten the window, select 30 minutes, 2 hours or 8 hours from preparation. The earlier deadline wins. Check the displayed local time against the UTC expiry in build.json. The worker checks this deadline before accepting the request and before committing the held candidate. Changing any input requires saving and authorizing a fresh request.

5. Pass the private inputs and fingerprints through your approved channel. The operator must verify job.json, source.tar, runtime.tar and build.json against the review, including each hash inside build.json. Verify the entry, dependencies, manifest, source revision, tenant, toolchain and expiry. Each authorization needs a unique nonce. A digest supplied by the uploader cannot authorize construction.

## Install reviewed material

Use one private directory per approved job, outside the checkout. Place the saved job.json, build.json, source.tar and runtime.tar there. For Python add the approved files under wheels. For Maven and [supported Gradle imports](java-projects.md#build-from-a-separately-resolved-gradle-lock) use the original repository layout under repository. [Node.js](node-projects.md#pnpm-and-yarn-classic) archives are embedded in job.json. Use mode 0700 for the directories, 0600 for local files and no links. Keep at least 256 MiB free for temporary staging, plus the input size and 256 MiB in Podman storage. Enforce a private host quota.

Stop the previous evaluation. Check both fingerprints against the authenticated decision, never just the same download. From the checkout run the inspection first. The operator adds `--install` only after accepting the exact inputs. Installation requires rootless Podman and fresh project and candidate volume names. It never replaces an existing reservation.

```sh
./quickstart.sh project-media --from-dir "$STAGED" --project-pin "$APPROVED_JOB_SHA256" --build-pin "$APPROVED_BUILD_SHA256"
./quickstart.sh project-media --from-dir "$STAGED" --project-pin "$APPROVED_JOB_SHA256" --build-pin "$APPROVED_BUILD_SHA256" --install
./quickstart.sh demo --trial-image "$TRIAL_ID" --project-pin "$APPROVED_JOB_SHA256" --build-pin "$APPROVED_BUILD_SHA256"
```

Omit both build pin options for a resolution-only job. The installer opens only approved relative paths, compares the source, runtime and package bytes and checks review expiry and holds. The isolated worker still rederives the edits, resolves the graphs and validates image construction. Installation does not authorize execution. If interrupted, keep the volumes offline until reconciled by the operator. Never repair or reuse a consumed build slot.

## Alternative manual staging procedure

Use fresh operator-owned local volumes in a dedicated evaluation account. Keep at least 256 MiB free for a held result plus storage for the project and toolchain. Apply a host volume quota. Never share these volumes between tenants. First follow the project volume creation steps in [offline resolution](project-resolve.md), stopping before starting the console. Run the following in the private staging directory. Set APPROVED_BUILD_SHA256 from the authenticated operator decision.

```sh
set -eu
test "$(sha256sum build.json | cut -c1-64)" = "$APPROVED_BUILD_SHA256"
test "$(sha256sum job.json | cut -c1-64)" = "$APPROVED_JOB_SHA256"
mountpoint=$(podman volume inspect --format '{{.Mountpoint}}' krino-eval-project)
for f in build.json source.tar runtime.tar; do
  test -f "$f" && test ! -L "$f" || exit 1
  podman unshare install -o 70 -g 70 -m 0400 "$f" "$mountpoint/$f"
done
podman volume create --label io.krino.local-evaluation=v1 \
  --label "io.krino.build=$APPROVED_BUILD_SHA256" krino-eval-candidates
dest=$(podman volume inspect --format '{{.Mountpoint}}' krino-eval-candidates)
podman unshare chown 70:70 "$dest"
podman unshare chmod 0700 "$dest"
cd "$KRINO"
./quickstart.sh demo --trial-image "$TRIAL_ID" --project-pin "$APPROVED_JOB_SHA256" \
  --build-pin "$APPROVED_BUILD_SHA256"
```

Demo vulnerability records remain synthetic. The opt-in worker performs real offline construction. It runs as UID 70 with no network, no manager socket, read-only inputs, two CPUs, 1536 MiB memory, 192 processes and 384 MiB temporary storage. The resolver and compiler also have process and time limits. Use a private operator-reviewed mirror to prepare material before staging. No credentials go into the worker.

## Request and inspect the result

1. In **Remediation → Run a controlled remediation trial**, choose **Approved project · Build candidate**. Compare both fingerprints and the dependency changes. Choose **Request trial**.
2. A different reviewer signs in separately, compares the scoped inputs and expiry and selects **Approve candidate build** or **Reject**. Approval expires within ten minutes or earlier with the scope. Either role can cancel. A started attempt consumes the output slot even on interruption. Never delete the reservation to retry. Reconcile the attempt, preserve the audit trail and obtain a fresh authorization.
3. Save the signed record before clearing or stopping. Compare its observer key against the worker log through a trusted channel. Inspect the private results with the following commands using the stored variables from staging.

```sh
python3 -IB scripts/verify_exercise.py "$RECORD" --pin "$OBSERVER_SHA256"
podman unshare sha256sum "$dest/$APPROVED_BUILD_SHA256"/{held.tar,inventory.json,components.json,resolution.json}
```

Require the signed build scope, operator fingerprints, request, distinct approval and held event. Compare the signed ticket, archive, file inventory, components and resolution hashes. Expand the target versions in the console. The worker reads installed Python or npm metadata and matches Java dependency bytes to unique approved JAR digests. A conflicting version takes precedence over a match. Missing or ambiguous identities remain unconfirmed. The private components.json covers the added application files only. Base image dependencies and independent scanner results require separate assessment. Require the exact manifest when submitting the archive for separate assessment. A cancelled, failed, stale or unverified result must remain isolated. The observer uses a temporary evaluation key. Preserve the approved inputs and evidence under the tenant's retention policy.

Stop the evaluation with `./quickstart.sh stop`. Neither stop nor clear authorizes removal of operator data. After archiving required evidence, obtain separate data-removal approval before retiring these exact volumes. Do not reuse the same authorization on a new volume.

**Limitations.** This path assembles a non-root application layer on a compatible runtime. It does not start customer code, claim application compatibility or vulnerability closure, publish an image, or deploy a workload. Separate application tests, independent security assessment, recovery review and release approval remain required.

## Repeat the disposable runtime check

On a clean x86-64 Ubuntu 24.04 worker with rootless Podman, the stock system Python, pip in the build interpreter, libseccomp, Go and both approved certifi wheels from deploy/automation/lab/build.sh, run the following from the repository root.

```sh
bash scripts/test_held_runtime.sh "$PRIVATE_LAB_WHEELS"
```

The test creates a minimal temporary CPython runtime from fixed local system files. It constructs a disposable freight calculation program through the signed worker path, verifies all four output hashes, rejects replay after restart and starts that exact candidate twice with networking and capabilities disabled. Each start must return 975 cents and find 113 trust roots in the installed certifi bundle. These values only apply to the fixed development case. The runtime is disposable, incomplete and unsuitable for reuse. The test does not accept arbitrary program sources, publish images or assert security closure. Retire the disposable environment and its local image store after testing.

## Verify transferred files in the console

Before clearing the held result, open **Evidence and worker identity → Verify private build files** on the authorized review workstation. Enter the observer fingerprint obtained separately from the trusted worker log. Select exactly held.tar, inventory.json, components.json and resolution.json from one approved private transfer. Keep the original filenames. Choose **Verify build files**. Use a current browser with Web Crypto Ed25519 support on localhost.

The browser verifies the signed worker payload, request and approval sequence, ticket, job and build binding, archive size and four SHA-256 fingerprints locally. It does not unpack, upload or execute these files. Treat any mismatch as an unverified transfer. Preserve both copies and the signed record. A match does not grant permission to execute or release the image.

## Compare package evidence after a worker stops

Open **Remediation → Compare a signed build with installed packages**. For a build with an approved original digest, leave the original manifest field blank to use the signed value. The console rejects another digest, and the transaction worker checks the same binding before any test. For older or source-only builds, supply the digest separately. The report records whether the baseline was bound to the approval. A digest in the signed request identifies the selected image. It does not independently prove source provenance. Enter the trusted observer fingerprint obtained independently and select the signed held record saved during the build. Supply the expected original platform manifest digest from the approved inventory. Use the same trusted Syft version and settings for the original, candidate and optional recovered image. Select image SBOMs in Syft JSON format, up to 8 MiB and 10,000 package records each. They must include the base64 image manifest and its SHA-256 digest. Do not use a filesystem-only inventory.

Choose **Compare packages**. The browser checks the Ed25519 signature, request and approval actors, candidate manifest digest and application layer. It checks the original and recovered manifests against the entered baseline. A matched change requires one copy of the expected version before and after, plus worker evidence of the target. Multiple versions, missing packages and additional changes require review. Compare recovery differences before accepting any restored state.

Use **Save comparison JSON** for a local report with package differences and input hashes. Only the original held record has a worker signature. A matching digest cannot authenticate the supplied package list. Scanner findings, runtime tests and separate recovery approval are still required. Files are read locally. Use **Clear files** to discard the view.


### Reassess the two images

After the comparison, an analyst can choose **Review paired scan**. The original comes from the approved digest you supply. The worker signature covers the held candidate. Authenticate the original digest and the Syft files separately. Obtain local scan approval for each exact image under the same application and platform. Missing, duplicate or remote-only selections stop the handoff.

Review the two digests, scanner approvals, start time and mode. Queue both scans explicitly. Use **Choose other approved images** to leave the pair. While the page is open choose **Save paired scan status** to retain the two queue IDs, manifest digests, job links by ID, scanner states, policy and declared feed identities alongside the build, ticket and receipt fingerprints. Save again after completion. Changing the selection, refreshing or leaving this page clears the temporary pairing. The jobs remain in History.

This JSON is an unsigned observation. Open each assessment to check actual coverage, feed usage and disagreements. Treat unavailable scanners, incomplete coverage and unmatched advisories as unresolved. A held build stays held. Recovery, independent verification and release each require separate evidence and authority.

### Compare captured findings

Choose **Compare findings** once both scans have captured results. Krino reads the two reports under the signed-in analyst account. It checks the manifest, application, scanner selection, policy, platform, run status and observation counts before comparing exact advisory, component and installed-version records. An upgrade may produce both an original-only row and a candidate-only row. Open the linked reports to reconcile them. Review feed differences, partial runs, conflicting changes and each engine's evidence. The original-only group shows exposures that may return on rollback.

Choose **Rescan original image** to authorize one fresh assessment of the original bytes. Its policy, engines and mode must match. This does not execute the image or roll back a workload. A repeat match shows the same finding in that image, without establishing a live recovery or independent closure. Older captures may have different inventory hashes because package records used to follow map iteration order. New captures order metadata paths and npm dependency keys deterministically.

Use **Save evidence JSON** for scope, receipt and inventory fingerprints, report references, per-engine evidence, disagreements and observed differences. **Save coverage CSV** includes failed engines with blank observation counts. **Print comparison** supports the browser PDF destination. Keep exports private. These are local observations. Only the original worker envelope carries the build signature. Keep that envelope separately.
