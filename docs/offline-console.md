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
