# Move a console to a disconnected workstation

Use the same reviewed Git revision, Linux architecture, supported Podman version and a dedicated unprivileged account on each end. Use a clean destination store. Follow [workstation prerequisites](evaluation-readiness.md). Allow 4 GiB in the image store and temporary space for all archive bytes plus 64 MiB. Each service archive is limited to 512 MiB. No Podman machine bridge is supported for this workflow.

## Connected operator

Build the selected services through a normal evaluation on a trusted workstation. Stop the evaluation. Review the images and their revision labels before exporting. The export includes only prebuilt Krino service images. It excludes the database volume, sessions, credentials, trial worker, scanner executables and intelligence media.

```sh
./quickstart.sh export-images --offline-kit /private/new-kit
```

For a separately provisioned live worker, pass `--include scanner` to include the audit service or `--include registry` to include both the audit and transfer services. All requested images must already exist. Export never builds or starts services. Keep the kit private. Transfer the same authenticated Git checkout separately.

## Approval

The approving operator verifies the source, service tags, image identities, artifact sizes and SHA-256 hashes in images.json against the reviewed build and checks freshness and revocation policy. Sign only your reviewed export. An example with an authorized Ed25519 key kept outside the media follows.

```sh
cd /private/new-kit
openssl pkey -in "$APPROVED_KEY" -pubout -outform DER -out signer.der
openssl pkeyutl -sign -rawin -inkey "$APPROVED_KEY" -in images.json -out images.sig
sha256sum images.json signer.der
```

Distribute the approved manifest fingerprint and trusted signer fingerprint via an authenticated channel separate from the media. An old approval must never silently authorize rollback. Only use trusted operator-generated OCI archives with fixed evaluation tags. Podman imports change local image storage. Never import customer application images as console services.

## Disconnected operator

Verify the checkout. Obtain both pins independently. Set KIT to the private directory containing the exported tar files, images.json, images.sig and signer.der. Then run the following from the checkout.

```sh
./quickstart.sh demo --offline-kit "$KIT" --kit-pin "$MANIFEST_SHA256" --signer-pin "$SIGNER_DER_SHA256"
./quickstart.sh status
```

The demonstration uses synthetic data. For live evaluation use `live` with the same three offline options plus the [authorized audit policy and media](approved-images.md). Registry operations require the scoped transfer grant and private, internal network. No public network is required by this import. Each startup needs the approved kit and both pins. Existing service containers must be stopped first.

The launcher verifies the selected revision, role set, signature and every archive before loading from private scratch. Existing conflicting images stop the operation. It launches by immutable local ID, with pulls disabled. There is no fallback build. Interrupted loads can leave matching images behind. Retry with the same authorized kit after checking storage, or use a new evaluation account if identities conflict. Save evidence before cleanup. Use [evaluation operations](evaluation.md) for backup and shutdown.

## Transfer a signed set of private inputs

Service images and private material have separate approvals. Use `./quickstart.sh delivery` to move approved scanner inputs and optional application dependencies to the same reviewed Linux checkout. No source lookup, registry pull, package download, database refresh or service startup occurs during delivery.

1. Use an encrypted private filesystem and a dedicated unprivileged account. Require trusted absolute paths with no links. Set `umask 077`. Keep input directories mode 0700 and files 0400 or 0600 with one link. Supply a short lowercase site identifier, for example `evaluation-west`, agreed with the recipient. Check its identity out of band. The label binds the approval to the named recipient, without encrypting content or authenticating the receiving machine.
2. Follow [approved images](approved-images.md) to prepare authorized manifests, scanner binaries and databases. Take the independently approved policy digest and verify the printed media fingerprint against the custodian's value. For projects follow [private builds](project-build.md) to prepare the approved job, dependency files and optional build inputs. Check the latest revocation record first. Authorize transfer and any applicable licensing separately. Never send a Clair token, registry credential or signing key. The transport deliberately refuses policies with Clair. Provision its private service and credential locally instead.
3. Reserve private scratch for the uncompressed scanner archive and project archive together plus 256 MiB. Allow at least the same again on the destination and Podman store. The engine-specific input limits continue to apply. Use external quotas. Each staged archive is capped at 12 GiB. Data is portable only while the approved policy, feeds and project authorization remain valid.

Example using Bash for scanner media and an optional project follows. Omit the project flags and directory for scanner-only use. Omit both scanner pins and its directory for a project-only handoff. Add `--build-pin "$BUILD"` to both sides for a separately reviewed candidate input set.

```bash
set -eu
umask 077
./quickstart.sh scanner-media --from-dir "$SCANNER" --audit-pin "$AUDIT"
./quickstart.sh project-media --from-dir "$PROJECT_DIR" --project-pin "$PROJECT"
scope=(--recipient "$SITE" --audit-pin "$AUDIT" --media-pin "$MEDIA" --project-pin "$PROJECT")
./quickstart.sh delivery export "$OUTBOX" "${scope[@]}" \
  --scanner-dir "$SCANNER" --project-dir "$PROJECT_DIR"
```

Review `inputs.json`, recipient, service kit revision, artifact hashes, source permissions and expiration. An authorized custodian signs only after reviewing the contents. The private Ed25519 key remains outside the output directory.

```bash
openssl pkey -in "$APPROVED_KEY" -pubout -outform DER -out "$OUTBOX/signer.der"
openssl pkeyutl -sign -rawin -inkey "$APPROVED_KEY" -in "$OUTBOX/inputs.json" -out "$OUTBOX/inputs.sig"
sha256sum "$OUTBOX/inputs.json" "$OUTBOX/signer.der"
```

Transfer the protected directory separately from the trusted pins. On receipt independently set the site ID, project and scanner pins, approval digest and signer fingerprint. Verification restages the allowlisted files and compares every archive hash, expiry and permission with the signed manifest. Review each engine fingerprint and issue date. A warning identifies inputs expiring within the hour. It requires no Podman installation. For installation, stop the evaluation and use fresh volume names in a clean account. No existing volume is overwritten. Quarantine interrupted installations. Retain old versions separately and obtain new approval before any rollback.

```bash
scope=(--recipient "$SITE" --audit-pin "$AUDIT" --media-pin "$MEDIA" --project-pin "$PROJECT")
approval=(--manifest-pin "$INPUTS_SHA256" --signer-pin "$SIGNER_DER_SHA256")
./quickstart.sh delivery verify "$INBOX" "${scope[@]}" "${approval[@]}"
./quickstart.sh delivery install "$INBOX" "${scope[@]}" "${approval[@]}"
./quickstart.sh live --audit-pin "$AUDIT" --offline-kit "$KIT" \
  --kit-pin "$IMAGE_MANIFEST_SHA256" --signer-pin "$IMAGE_SIGNER_DER_SHA256"
```

Use an independently signed scanner service kit for the last command. Confirm the expected feed basis and dates in Integrations. The [trial worker](project-build.md) runs separately, in demonstration mode with a pinned local worker image. A transfer permits neither candidate construction nor deployment. Before retirement, use [backup and recovery rehearsal](evaluation-recovery.md#back-up-and-rehearse-an-upgrade-from-the-launcher). Private host prerequisites, operator identities, vendor software rights, external service keys and independent signer trust remain site responsibilities.

## Install and refresh one disconnected delivery

Use a rootless Linux account on the receiving host. On Fedora keep SELinux enforcing and install the prerequisites in the [Fedora guide](evaluation-readiness.md#fedora-workstation), including Git and OpenSSL 3. Work under the same verified revision at both ends. Use a disposable account for a different service revision. The installed service IDs must match the signed kit exactly. Never delete conflicting service tags automatically.

This workflow combines signed console services and independently approved scanner or project inputs. Signing authority, resource limits, each worker's authorization and protected storage requirements still apply. Reserve scratch for all service archives, both input sets and their overhead together. In the Podman graph reserve at least the larger of 4 GiB or the service archive total, plus the input sets, 256 MiB and room for unpacked layers and prior generations. Use private encrypted scratch and allow for a second full copy on export. Every service archive is limited to 512 MiB.

### Prepare the delivery

Build or obtain the [approved isolated worker](project-build.md) separately. Use its full local image ID, without the SHA-256 prefix. The following Bash example includes the worker, its approved project and offline scanner inputs. For scanner-only use omit both trial IDs, both project options and the build pin. For project-only use change both service selections to `demo` and omit both scanner pins and the scanner directory. For a resolution-only project omit the build pin.

```bash
set -eu
umask 077
./quickstart.sh export-images --offline-kit "$KIT" --include scanner --trial-id "$TRIAL_ID"
```

Review and sign the service export as above. Include the trial toolchain only if redistribution, review and capacity permit. For a larger toolchain preinstall the exact approved worker locally, omit both `--trial-id` options and pass `--trial-image "$TRIAL_ID"` only to the project launch. Confirm that the worker contains no credentials. Keep registry grants and Clair credentials local.

```bash
scope=(--recipient "$SITE" --audit-pin "$AUDIT" --media-pin "$MEDIA"
       --project-pin "$PROJECT" --build-pin "$BUILD" --trial-id "$TRIAL_ID"
       --include scanner --kit-pin "$IMAGE_MANIFEST_SHA256" --kit-signer-pin "$IMAGE_SIGNER_DER_SHA256")
./quickstart.sh delivery export "$OUTBOX" "${scope[@]}" --services "$KIT" \
  --scanner-dir "$SCANNER" --project-dir "$PROJECT_DIR"
```

Review and sign `inputs.json` as above. Transfer the entire protected outbox to the private inbox. Transport the latest authorized fingerprints and revocation decisions separately. Reject any missing, expired or unapproved input.

### Verify and run

Recreate the same `scope` array using trusted site records on the receiving host. Set the approval values from the private input approval. Verification needs no Podman and starts nothing.

```bash
approval=(--manifest-pin "$INPUTS_SHA256" --signer-pin "$SIGNER_DER_SHA256")
bundle=("$INBOX" "${scope[@]}" "${approval[@]}")
./quickstart.sh delivery verify "${bundle[@]}"
./quickstart.sh stop
./quickstart.sh delivery install "${bundle[@]}"
./quickstart.sh delivery launch "${bundle[@]}" --run scanner
./quickstart.sh delivery history
```

Open the printed loopback address and sign in. Confirm engine availability, source basis and expiry in the console before scanning. A ready service alone does not establish scanner coverage. For an authorized internal registry, export and select `registry` instead of `scanner` and pass the separate locally provisioned `--transfer-pin "$TRANSFER"` to the scanner launch. Without this grant no registry service starts. Add `--retain-originals` only with existing authorized local evidence volumes. To also attach the separately provisioned private review workflow, include `--review-build` alongside retention. The delivery never creates, transfers or renews these grants.

To exercise the project on the same installation, stop the scanner before switching roles. A project launch uses the demonstration console with a real isolated trial worker. The sample assessment remains synthetic.

```bash
./quickstart.sh stop
./quickstart.sh delivery launch "${bundle[@]}" --run project
```

Follow [the separate build approval and comparison steps](project-build.md). Keep candidates on hold. Submit a held candidate for a new scanner approval with its exact manifest and the original image before comparing findings. No deployment, candidate promotion or transfer of assessment authority occurs.

### Refresh and recover

Stop services and repeat verification and installation with a new signed scanner generation. Generations are addressed by the private input manifest digest. Installation never overwrites an earlier generation. If interrupted, quarantine partial volumes. A ready marker is created only after all imports succeed. Every launch verifies the signed delivery again, checks current local service identities and mounts the chosen input volumes read-only. Retain the signed delivery for repeat launches.

Use `delivery history` to see installations, UTC launches and signed retirement or recovery decisions. A combined kit reserves `krino-eval-candidates-<build SHA-256>` for a held build. Another approved build can use its own reservation in the same store. Repackaging a prior build with a new scanner grant cannot reset a single-use authorization. Keep the original reservation, including any older unversioned reservation. For scanner renewal use a scanner-only kit.

To switch back to an eligible generation, stop the services and verify the old approval, revocation status, checkout, installed service identities and input freshness. Launch with the original pins. If the generation is retired, complete the recovery procedure below first. Restore the database [separately](evaluation-recovery.md) if needed. No selection ever falls back to the latest tag or a public download.

### Retire or recover a combined installation

Retire a generation to prevent new launches of its scanner and project workers. Recovery restores eligibility for a separate launch. Neither operation starts a worker, undoes a build, overwrites data or grants deployment authority. The procedure applies to combined installations with a local installation ID. Retain older kits without this ID in their original account. Use a clean account and new approvals when moving to a new revision.

On the receiving Linux workstation, check the exact installed delivery fingerprint in history. With the `approval` array from verification above, set `REVIEW` to a **new** absolute path under a private directory. A direct request needs the recipient's signed `inputs.json`, `inputs.sig` and `signer.der`. This allows retirement even after expiry. Recovery requires unexpired input grants.

```bash
./quickstart.sh delivery history
operation=retire
decision=("$INBOX" --recipient "$SITE" "${approval[@]}" --operation "$operation" --decision-dir "$REVIEW")
./quickstart.sh delivery request "${decision[@]}"
```

An authorized reviewer checks the printed decision SHA-256 through a separate channel. Review the operation, recipient, checkout revision, delivery, random installation ID, sequence, previous event and time window in `decision.json`. Do not reformat it. Approve only a current request under site policy. The Ed25519 decision key must be distinct from both input and image signing keys. Keep it on the signing host. In a private copy of the review directory run

```bash
umask 077
openssl pkey -in "$DECISION_KEY" -pubout -outform DER -out signer.der
openssl pkeyutl -sign -rawin -inkey "$DECISION_KEY" -in decision.json -out decision.sig
sha256sum decision.json signer.der
```

Return only the public key and signature to `$REVIEW`. Set `DECISION_SHA256` and `CUSTODIAN_DER_SHA256` from the approved request and trusted site key record, independently of the returned files. On the receiving workstation, apply within 15 minutes of generating the request.

```bash
./quickstart.sh stop
./quickstart.sh delivery apply "${decision[@]}" --decision-pin "$DECISION_SHA256" \
  --decision-signer-pin "$CUSTODIAN_DER_SHA256"
./quickstart.sh delivery history
```

For recovery repeat the entire procedure with `operation=recover` and a fresh review directory and signature. Verify the original full delivery and then use the launch instructions above. If any grant expired, prepare fresh media. Missing, damaged or conflicting service images require a clean installation. A generation permits 16 retirement and recovery cycles followed by a final retirement.

Back up the decision files, pins and history independently. Preserve `krino-ready-*`, `krino-launch-*`, `krino-decision-*`, `krino-audit-approved-*`, `krino-eval-project-*` and candidate volumes under site policy. Do not prune unused volumes. The launcher verifies retained signatures and sequence continuity. The rootless account controls the store and supplies approved signer pins. Local records cannot detect removal of the newest events by that account. Reconcile history against the external decision log before reuse.

### Schedule scanner renewal without interrupting a session

For a scanner-only combined delivery, the connected custodian prepares and signs another complete kit for the same services, tenant, images, limits and engines. Use the existing export and independent signature procedure above. Keep the old scanner policy directory. Configure an operator timer on the receiving host using the next delivery's exact verification arguments. Use a rootless account and a private environment file for the approved paths and pins.

```sh
./quickstart.sh delivery renew "$NEXT" --recipient "$SITE" \
  --manifest-pin "$NEXT_MANIFEST" --signer-pin "$SIGNER" \
  --include scanner --kit-pin "$KIT" --kit-signer-pin "$KIT_SIGNER" \
  --audit-pin "$NEXT_POLICY" --media-pin "$NEXT_MEDIA" \
  --prior-policy "$PREVIOUS/scanner" --prior-pin "$PREVIOUS_POLICY" \
  --prior-manifest "$PREVIOUS_MANIFEST" --within-hours 3
```

For a registry kit, use the signed `--include registry` selection. Use a window of 1–12 hours. Each run verifies every file before reporting whether renewal is due. Allow the temporary space and hashing time of a full verification, plus a second scanner generation and the normal installation reserve. The previous local volume and completion marker must match the operator's pins. The replacement needs a later minimum expiry and at least one new evaluation database. Changed databases require newer issue times and different digests. Changed assessment permissions, service images, historical refreshes and Grype compatibility changes require separate provisioning. No Clair tokens may travel with a kit.

A due tick stages a new private volume and records completion. Repetition verifies the existing installation markers. It never loads changed service images, stops workers, starts scanners, deletes the previous generation or grants activation. Use `delivery history`, stop the current evaluation and explicitly launch the newly approved generation as above. Only after reviewing that result should the operator advance the timer's prior pins. On failure, retain the original generation and investigate any incomplete volume before retrying. Expired inputs remain unusable.

## Review a delivery in the console

An analyst can open **System health → Review an offline delivery** on localhost or over trusted HTTPS in a browser with Ed25519 support. Select only the three small files `inputs.json`, `inputs.sig`, `signer.der` from the delivery root and `images.json`, `images.sig`, `signer.der` from its services directory. Supply the four separately approved lowercase SHA-256 values for each manifest and public key. Never select private keys, credentials or archives. The browser checks both signatures locally.

Choose **Check signatures** and confirm the receiving site, worker grants, revision and service identities. Choose a supported action and **Save request**. Send its fingerprint separately for operator approval. The request expires within 15 minutes or earlier for an expiring input. Expired inputs support only a retirement request. A downloaded request has no authority on its own.

On the rootless receiving host, use the exact approved revision and absolute paths. Set `REQUEST` to the transferred file and `APPROVAL` to the independently approved request fingerprint. Supply the enrolled site and public key pins from host policy. Start with a verification request.

```sh
chmod 600 "$REQUEST"
./quickstart.sh delivery-request verify "$DELIVERY" --request "$REQUEST" \
  --recipient "$SITE" --approval "$APPROVAL" --signer-pin "$SIGNER" \
  --kit-signer-pin "$KIT_SIGNER"
```

For a separately reviewed action change `verify` to `install`, `scanner`, or `project` and use the corresponding new request and approval. The host rechecks media and enforces the same permissions as direct delivery. No browser operation controls Podman, signs a decision or authorizes a build.

For `retire` or `recover`, add `--decision-dir "$REVIEW"` with a new private destination. This prepares the decision for the custodian procedure above. The analyst can check the signed decision against the delivery in the browser before the receiving operator uses `delivery apply`. The host verifies installation identity, history and expiry. Consult `./quickstart.sh delivery history` for the actual outcome.

## Switch scanner generations with an approved fallback

Use `cutover scanner` after staging a renewal when **both** generations remain authorized and unexpired. This operation starts services. It requires an existing, drained evaluation database, the same signed scanner-only service kit, revision, recipient and input signer, and two installed scanner-only deliveries. It does not attach registry, project, private review or retention volumes. Keep the previous signed delivery. Check revocation records and obtain explicit permission for fallback. Complete all work and stop the evaluation first.

```sh
./quickstart.sh stop
./quickstart.sh cutover scanner --recipient "$SITE" --signer-pin "$SIGNER" \
  --kit-pin "$KIT" --kit-signer-pin "$KIT_SIGNER" \
  --prior-delivery "$PREVIOUS" --prior-manifest-pin "$PREVIOUS_MANIFEST" \
  --prior-audit-pin "$PREVIOUS_POLICY" --prior-media-pin "$PREVIOUS_MEDIA" \
  --delivery "$NEXT" --manifest-pin "$NEXT_MANIFEST" \
  --audit-pin "$NEXT_POLICY" --media-pin "$NEXT_MEDIA" --authorize-fallback
```

The launcher rechecks signatures, all media, installed service identities, retirement decisions and renewal scope. Before starting the processor it queries the new worker over its private Unix socket, checks the policy and feed identities and refuses reported media issues. A startup failure requires a confirmed shutdown and revalidation of the prior generation before fallback. Both use the same evaluation database. Neither operation reverts database changes. Loss of expiry or eligibility prevents activation. A failed target returns nonzero even when the authorized fallback passes. Inspect `./quickstart.sh status` and `./quickstart.sh delivery history`. Confirm the actual feed basis and run an approved sample before advancing the timer. A catalog check alone cannot establish engine accuracy.

For a service revision change use the separate [database and service cutover](evaluation-recovery.md#cut-over-a-stopped-evaluation-and-verify-fallback) procedure. That dedicated recovery account runs demo services only.
