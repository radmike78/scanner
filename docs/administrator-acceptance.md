# Administrator acceptance for private evaluation

The bundle supports a controlled evaluation of the Linux amd64 CLI and
saved-assessment service. A distribution for disconnected production still
needs approved scanner binaries, signed current content, database and
identity infrastructure, operational qualification, legal review and
release signatures. Preserve [the single readiness matrix](release-readiness.md).
Do not publish images or sign releases during this procedure.

## Establish trust and stage

Use a disposable, access-controlled lab, approved test identities, synthetic
data and accurate UTC time. Assign a platform administrator, database
custodian and independent security reviewer. Keep tenant, migration,
backup, reviewer, operator and runtime keys separate. Never put credentials,
raw customer records or private key material in evidence. Redact sensitive
records before retention. Keep originals under the owner's retention policy.

Require Linux amd64, a private filesystem with at least 1 GiB free for
staging, Python 3.11+, OpenSSL 3 and an independently trusted checkout.
Use a separate machine or snapshot for each upgrade. Before extraction,
obtain approval for the exact revision and the Ed25519 build public key
out of band. Place the ZIP, outer in-toto JSON and detached .sig together in
an absolute private 0700 directory owned exclusively by this account.
Use the verifier in the trusted checkout. Never run a verifier from a
download before establishing trust.

```sh
set -eu
umask 077
python3 -B scripts/private_bundle.py stage "$BUNDLE" --revision "$REVISION" --public-key "$BUILD_KEY"
ROOT="$BUNDLE/staged-$REVISION"
python3 -IB "$ROOT/scripts/acceptance.py" staged "$ROOT" --revision "$REVISION"
```

Staging verifies an isolated archive copy, rejects unsafe paths, duplicates,
unlisted files and inconsistent inner statements, then installs a new tree.
An existing target stops staging. The staged check detects transfer changes
against the internal inventory. Only the independently verified signature
establishes trust. Record the approved digest separately and protect staged
files from modification. Review prerequisites.json, both linked CycloneDX
inventories and license notices. Obtain independent entitlement and signer
approval for every additional binary, registry digest and content set.

## Exercise the deployment

Use [platform storage](platform-storage.md) for versioned migrations,
role enrollment, TLS readiness, review checkpoints and authenticated restore.
Use [deployment instructions](../deploy/platform/README.md) for Podman,
Kustomize or Helm. Provision one database identity per worker and a separate
review identity per tenant. For a rehearsal on a disposable host with an
approved source checkout, local Go module cache, PostgreSQL tools and
Docker, run `scripts/test_platform.sh docker benchmark` as a non-root user.
It creates and destroys a private test database. Never point the harness
at an existing service.

In the authorized lab run these checks as the dedicated account. Use the
approved manifest SHA-256 without its prefix for cluster checks. Capture
only the two platform pods from the dedicated namespace. Keep the private
JSON local. The commands require read-only access to those pods. A captured
spec cannot prove runtime seccomp or network enforcement.

```sh
python3 -IB "$ROOT/scripts/acceptance.py" podman
kubectl -n krino-platform get pods -l 'app.kubernetes.io/name in (krino-worker,krino-console)' -o json > pods.json
python3 -IB "$ROOT/scripts/acceptance.py" kubernetes pods.json --image-sha256 "$MANIFEST"
oc -n krino-platform get pods -l 'app.kubernetes.io/name in (krino-worker,krino-console)' -o json > admitted.json
python3 -IB "$ROOT/scripts/acceptance.py" openshift admitted.json --image-sha256 "$MANIFEST"
```

For each service run `krino-platform ready --config "$LOGIN" --role "$ROLE"`
from the protected workstation. Use a monitor certificate to check /health
and /ready. Verify a viewer cannot perform monitor or approval actions.
On a disposable tenant interrupt a worker during assessment, verify lease
recovery and ensure the old worker cannot submit late results. Confirm
a stale stream fails readiness and a failed run remains incomplete.

Before upgrades pause submissions and timers, drain workers, export signed
review and audit checkpoints, take and authenticate a database dump and
restore into an isolated database. Record old and new artifact digests and
schema versions. Apply migrations once with the migration identity.
Validate readiness, cross-tenant denials, evidence freshness and audit
continuity on the copy first. Switch only after reviewer approval. For
rotation provision a replacement login, CA or overlapping key, stage a
new immutable Secret and restart one service at a time. Verify new access,
retire old grants and confirm revoked identities fail. Do not reuse
an earlier login across tenants. If checks fail, isolate writes, retain
the failed database and replay evidence, restore the authenticated
pre-upgrade database into a fresh instance, deploy the prior verified
artifacts and credentials, and reconcile newer writes before reopening.
Never downgrade a live schema in place. Record elapsed recovery time,
data loss window and the custodian's decision against site objectives.

## Evidence required from each lab

Obtain hardware sized for the approved test dataset. Record host models,
vCPU count, RAM, storage, network and versions before the run. For engine
tests use a private registry, independent Clair database and capacity for
four workers, all local feeds and cold and warm image caches. For GPU
tests use a supported NVIDIA device and licensed driver stack. Use licensed
hypervisors and guest media. Only use environments specifically authorized
for the tests. Treat every missing prerequisite as blocked.

| Gate | Owner, access and minimum exercise | Evidence that must be independently reviewed |
|---|---|---|
| podman | Linux operator with subuids, subgids, cgroup v2 delegation and private database network | Rootless preflight, successful worker job, actual UID, limits, restricted egress and restart |
| kubernetes | Namespace administrator with restricted admission, enforcing CNI and read-only observer | Ready pinned pods, allowed database and denied other traffic, approved schedule through worker, disruption recovery |
| openshift | Project administrator with restricted-v2 and no additional SCC grant | Same tests plus admitted SCC and assigned nonzero arbitrary UID on volumes |
| runtime | Separate sensor administrator with approved Falco deployment and isolated signing service | Key isolation, scoped event delivery and visible loss or stale batch alarm |
| database | DBA with two disposable tenants, distinct worker and console roles, restore host | Versions, negative isolation tests, restore and rotation logs, sustained queue timing, CPU, I/O, network and memory |
| scanners | Registry pull-only test credential, Clair service and PostgreSQL, pinned feeds and engine versions | Same immutable vulnerable and patched digests per architecture, independent ground truth, raw per-engine findings, precision, recall, FP/FN, CPU, peak memory, storage, network and repeated sequential/concurrent cold/warm timings |
| linux | Authorized Debian and RPM guests with read-only inventory access | Exact installed versions including backports, vendor advisory comparisons and offline disk extraction chain |
| windows | Licensed guest, servicing inventory permission and offline copy | Installed, pending and superseded packages compared with DISM and vendor records |
| vmware, nutanix, kubevirt | Separate read-only vCenter, Prism and OpenShift Virtualization inventory identities | Each platform's management ID bound to independently acquired guest data, changed or foreign IDs rejected |
| ai | GPU lab owner with device reader and model publisher trust key | Device and runtime versions, SBOM, valid and tampered inert model provenance and inference access controls |
| compliance | Approved assessor with licensed STIG and CIS content and approved OpenSCAP version | Entitlement, profile signatures, actual XCCDF outcomes, missing rules and independent OSCAL and POA&M review |
| identity | Test IdP administrators, OIDC client, SAML metadata, test smartcard reader, PIV credentials and CA revocation service | Interactive flows, replay and revoked credential denials and cross-tenant separation. Keep unavailable protocols open |
| remediation | Change authority, independent assessor and isolated workload rollback target | Exact approval, candidate record, rollout, successful rollback and separately verified post-change evidence |
| disconnected | Air-gapped administrator with signed offline media and independent anchors | Transfer integrity, installation without egress, stale and rollback rejection, restored service |
| security | Independent assessor under signed rules of engagement | Approved scope, findings and retest report with explicit residual risk decisions |

## Check the evidence set

Use `python3 -IB scripts/acceptance.py requirements` to print the exact
gate and artifact names. In an owner-private 0700 directory make one
subdirectory per gate. Store each sanitized nonempty artifact as
`NAME.evidence` (up to 32 MiB each). Use a distinct artifact for each
check. For larger originals use a signed manifest referring to the
protected original and review that original separately. Provision each
gate's independently approved Ed25519 key as `GATE.pem` in an independent
trust directory. The security reviewer must have a separate key.

Only after accepting the actual exercise, the reviewer supplies record.json
and its raw Ed25519 record.sig in that gate directory. The JSON fields are
`schema` equal to `krino.lab-review/v1`, `gate`, `revision` (40 lowercase hex),
`reviewed_at` and `expires_at` (timezone-aware ISO 8601), and `artifacts`,
an object mapping every required name without the extension to its lowercase
SHA-256 hex. Never use a successful internal test as an external review.

```sh
python3 -IB "$ROOT/scripts/acceptance.py" reviews "$LAB" --revision "$REVISION" --trust "$REVIEW_KEYS"
```

Missing, expired, altered or wrong-revision records fail the command.
It checks signed records and bytes only. Humans must verify the quality,
independence and provenance of each exercise. No command certifies
compliance or authorizes a release.

## Disconnected private evaluation install and rollback

Require Linux x86-64, a dedicated non-root account, a trusted PATH with
Python 3.11+ and OpenSSL 3, and a private local POSIX filesystem with
atomic rename, locking and at least 1 GiB free. Transfer the ZIP and
outer statement plus its approved detached signature. Separately verify
the SHA-256 of `krino-installer.pyz` against the independently authorized
build record **before** running it. Obtain the public key and revision
from the release authority. A digest copied from the same transport
cannot establish trust. Keep build media separate from the installation.

```sh
set -eu
umask 077
test "$(sha256sum < "$INSTALLER" | cut -d' ' -f1)" = "$APPROVED_INSTALLER_SHA256"
mkdir -m 700 "$PREFIX"
python3 -ISB "$INSTALLER" activate "$BUNDLE" --revision "$REVISION" --public-key "$BUILD_KEY" --prefix "$PREFIX"
python3 -ISB "$PREFIX/current/scripts/acceptance.py" staged "$PREFIX/current" --revision "$REVISION"
```

This selects an authenticated version directory under the private prefix.
No Git checkout, Go toolchain, package registry, network or running service
is needed for activation. Never execute files from an unverified ZIP.
For upgrades or rollback, first follow the database recovery procedure
above and stop affected services. Use the target revision's approved
bundle, signature, verifier and key. Repeat the activation command with
`--expected-current "$OLD_REVISION"` and omit mkdir. Verify staged files
and readiness before restarting submissions. The selector changes
atomically. A missing or modified target, wrong prior revision or invalid
signature requires investigation. Do not overwrite a suspect release.
The installer does not provision databases, run migrations, change
credentials, install collectors or start services. Review prerequisites
and licenses for those components separately. Keep the prior verified
media and authenticated database backup until recovery is accepted.
