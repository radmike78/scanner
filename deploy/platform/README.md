# Private platform deployment

This optional installation runs a saved-assessment worker and an authenticated
review console. Use a dedicated external PostgreSQL database for durable
storage, backups and recovery. Run migrations, role enrollment and intake
from separate administrator and manager workstations as described in
[platform storage](../../docs/platform-storage.md). Neither service receives
database administration privileges, Kubernetes API access or a runtime socket.
Leave the offline result-import chart unchanged for disconnected conversion.

## Build and verify offline

Use a clean private checkout with the locked Go toolchain and verified
module cache. Use Python 3.11 or newer. Build only on trusted infrastructure.

```sh
umask 077
go mod verify
mkdir -m 700 "$BUNDLE"
GOPROXY=off python3 -B scripts/platform_image.py build "$BUNDLE"
```

The bundle contains the Linux amd64 binary, an untagged OCI archive with
license files, a linked-module CycloneDX SBOM and an **unsigned** in-toto
statement over those three files. No remote base image is needed. Have the
approved signer independently verify the build and sign the exact statement
bytes with the authorized Ed25519 key. Place the raw 64-byte signature at
`krino-platform.intoto.json.sig`. Pin the public key and full revision out of
band. Never accept a key from the bundle. Before import, on a trusted host
with exclusive access to the files, run the verifier from the trusted checkout.

```sh
python3 -B scripts/platform_image.py verify "$BUNDLE" --revision "$REVISION" --public-key "$TRUSTED_KEY"
```

The detached statement covers archive bytes. Private registry publication,
registry manifest signing, release key custody and an independent build
attestation are separate approval gates. No production signature is supplied.

## Rootless Podman

Use cgroup v2 and a dedicated service account. Create an administrator-managed
`krino-postgres` network with egress restricted by the host firewall to the
approved database IP and TCP port 5432. Verify the restriction first. Supply a
private 0700 directory containing only 0600 db.json, ca.pem and password
files. Use absolute paths within /run/krino in db.json. Use dedicated files
that can be SELinux relabeled. Load only the verified archive and check the
image configuration SHA-256 against the trusted build record.

```sh
podman load -i "$BUNDLE/krino-platform.oci.tar"
deploy/platform/podman-worker.sh "$CONFIG_DIGEST" "$WORKER_DIRECTORY"
```

Run the console with the verified binary on the manager's workstation using
a dedicated console identity and loopback mTLS. Use separate principals
for intake and administration. Stop the worker with `podman stop -t 30
krino-assessment-worker`. Preserve the default seccomp and SELinux policies.

## Kubernetes and OpenShift

1. Use a dedicated empty krino-platform namespace with restricted admission,
   enforced NetworkPolicy and no additive allow policies. Configure encryption
   at rest and private digest-pinned image availability. Require restricted-v2
   on OpenShift. Verify that the database has a private IPv4 address outside
   the cluster with an IP SAN, SCRAM and TLS. DNS egress is blocked.
2. Provision immutable Secrets named krino-worker and krino-console through
   the approved secret manager. Both need db.json, ca.pem and password with
   different database identities. The console also needs console.json,
   server.crt, server.key and client-ca.pem. Optional client.crl and
   federation.pem must match the configured verification policy. Use absolute
   paths under /run/krino, port 8443 and a server certificate for 127.0.0.1.
   Never put secrets in chart values. Only the init container sees the
   read-only projected volume. It copies selected keys into bounded tmpfs
   with 0600 mode for the assigned non-root UID. The main mount is read-only.
3. Select a previously completed or partial job in that tenant. Bootstrap
   the first job with the workstation worker if needed. Choose one renderer.
   Use the authorized private registry **manifest** digest for IMAGE_DIGEST.

```sh
scripts/render_platform.sh "$TARGET" "$IMAGE_DIGEST" "$DATABASE_IP" "$JOB" > private.yaml
helm template krino-platform deploy/platform --namespace krino-platform \
  --set-string platform="$TARGET",digest="$IMAGE_DIGEST",databaseIP="$DATABASE_IP",job="$JOB" > private-helm.yaml
```

4. Inspect the resources and perform server-side dry run with the platform
   administrator. After approval apply one rendering. Verify role readiness,
   actual worker heartbeat via fleet and a completed intake. A process exit
   restarts the container. Database readiness failures do not cause restart
   storms. Check /health and /ready through the authenticated console.
   Use authorized loopback-only port forwarding to the console pod on 8443.
   No external Service or anonymous health endpoint is installed. Restrict
   port forwarding, exec and pod modification to administrators.
5. Use one deployment per worker login. Never scale shared credentials.
   For rotation stop affected deployments, replace immutable Secrets and
   recreate pods. For upgrades drain jobs and follow the database backup and
   restore procedure first. Retain the old signed bundle, rendered manifests
   and secret versions. Roll back compatible manifests and identities only
   after checking schema compatibility. Restore a verified database copy
   before reverting an incompatible schema. Reconcile any newer writes.

Live cluster admission, network isolation, worker disruption, arbitrary UID
volume behavior, Podman, upgrades and disaster failover require external
acceptance. These manifests do not deploy a scanner, privileged collector,
identity provider or database operator.

## Optional signed stream console

Choose this mode instead of the fixed job console when the tenant needs
a read-only dashboard for the latest signed renewal. It keeps the worker
and network policy unchanged. Provision a separate immutable Secret named
`krino-current` with the console files described above, a **reader**
database login, `policy.json` and `producer.pem`. Supply an independently
approved policy and producer public key. Each projected file is limited
to 128 KiB. Never include the producer signing key. Follow the
[read-only tenant settings](../../docs/platform-storage.md#read-only-signed-stream-console).
Replace the Secret and restart the pod under the administrative change
procedure for key or policy rotation.

```sh
scripts/render_platform.sh "$PLATFORM" "$DIGEST" "$DB_IP" --stream payments > private.yaml
helm template krino-platform deploy/platform --namespace krino-platform \
  --set-string platform="$PLATFORM",digest="$DIGEST",databaseIP="$DB_IP",stream=payments
```

Select exactly one job or stream. When upgrading from a fixed job, clear
the prior job value. Use the same restricted namespace and port-forward
procedure. Readiness stays false until the selected signed assessment can
be verified. A valid partial assessment is readable. Observe coverage
separately. The readiness command checks the stream. Check the TLS endpoint
with a dedicated monitor identity too. For rollback restore the prior
reviewed manifest and its matching Secret. Never roll back an approved
policy epoch to make an expired assessment readable.

### Connect a tenant monitor

Use a tenant-local Prometheus agent in the console network namespace.
Use the existing HTTPS loopback listener, a dedicated monitor certificate,
its private key and the pinned console CA. Keep host and SAN verification
enabled. Set the scrape job to `krino-console`, path `/metrics` and interval
30 seconds. Do not expose the console or reuse review credentials.
Validate `promtool check rules monitoring/alerts.yml` with your approved
Prometheus version and load the file through `rule_files`. The example
thresholds are evaluation defaults. Test a denied scrape for over two
minutes, a partial capture and a short-lived monitor certificate. Require
notification and resolution in the assigned tenant's Alertmanager before
enabling delivery. Monitor each expected target separately for removal.
No incident payloads or webhooks are configured by Krino.
