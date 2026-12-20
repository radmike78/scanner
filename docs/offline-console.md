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
