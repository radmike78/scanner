# Administrator acceptance for private evaluation

The bundle supports a controlled evaluation of the Linux amd64 CLI and
saved-assessment service. A distribution for disconnected production still
needs approved scanner binaries, signed current content, database and
identity infrastructure, operational qualification, legal review and
release signatures. Preserve [the single readiness matrix](release-readiness.md).
Do not publish images or sign releases during this procedure.

## Integration credential rotation

Use an operator-owned configuration directory with no links or shared
writers. Prefer a managed credential reference. For CLI-managed text
credentials, use the documented secret role with `--secret-stdin` over a
private pipe (1 MiB maximum). Never use `--set` for secrets. File
references must resolve to regular private files. Record the previous
reference securely before rotation. After a successful connection and
permission check, revoke the old credential and remove its file once all
consumers have switched. Rotation and removal deliberately leave earlier
files intact for other consumers. After interruption reconcile unreferenced
files before restoring access. Do not copy this directory into evidence.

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
JSON local. The commands require read-only access to those pods. The check accepts the supplied job or stream command and readiness arguments
only. Use the unmodified platform profiles, including the staging secret mode.
Keep the published resource quantities on both containers and the 8-second
readiness timeout, 15-second period and two-failure threshold. Staging and
the application must share the effective non-root UID because the staged
credentials are owner-only. With no UID override Kubernetes inherits the
image UID 65532. OpenShift must supply an admitted nonzero UID. Reject a
capture with conflicting Ready conditions. For any mismatch compare with
the pinned render and inspect admission changes. Never edit the capture
to make it pass. A captured spec cannot prove runtime seccomp or network
enforcement.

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
python3 -ISB "$INSTALLER" verify "$BUNDLE" --revision "$REVISION" --public-key "$BUILD_KEY" --prefix "$PREFIX"
python3 -ISB "$PREFIX/current/scripts/acceptance.py" staged "$PREFIX/current" --revision "$REVISION"
```

After activation or recovery and before using any installed code, repeat
the verification with the independently authenticated installer and
approved media. Supply `--prefix` to compare the current selection, files,
directories and permissions against the signed package. This uses private
temporary space under the prefix and leaves the selection unchanged.
The staged inventory alone only checks local consistency. Keep the
reviewer keys in a separate directory outside the evidence tree, owned by
root or the verifier with no group or other write access to keys or directory.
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

## Internal baseline and boundaries

**Internally tested within the stated scope.** The CLI and mTLS console
handle saved assessments, evidence access, report exports and role-separated
review. PostgreSQL persists tenant workloads, jobs, history and audit records.
Disposable tests exercise job interruption, key rotation and authenticated
restore. Offline tests cover signed input checks, archive integrity, selector
upgrade and rollback. The build emits linked-module inventories and unsigned
statements. Check the packaged verification receipt against the candidate
revision before relying on these results.

**Engineering still required.** Inventory scheduling and imported evidence
do not yet drive a complete four-engine workload scan. Finish worker handoff,
shared acquisition, isolation and resource accounting with the real Clair
service and database. Finish live guest, hypervisor, sensor and GPU collection,
entitled controls, browser identity and independent remediation execution.
The platform supports brokered SAML. Native SAML is unfinished. Production
disconnected media, wider connector coverage and release automation remain
open. Track these items in the matrix even after a preflight succeeds.

**Who can close the remaining work.** Engineering owns missing software.
A lab administrator must supply controlled systems, trusted endpoint
identities and approved versions to exercise each integration. Collection
and enforcement cannot be established from exports or rendered manifests.
Independent owners must supply accuracy labels, benchmark licenses, signing
authority, security assessment and legal approval. Those decisions cannot
be issued by the build service or inferred from a green workflow. Do not
put production credentials, signing keys or restricted content in this
handoff.

## Coordinated assessment and remediation intake

Use one private case directory and a single change record for the exercise. The rows below allocate the work. The complete gate table below remains authoritative.

| Track | Engineering work | Infrastructure | Administrator decision | Independent evidence |
| --- | --- | --- | --- | --- |
| Registry and S0 | Preserve all 15 choices and partial states. Connect retained originals to independent inventory production | Isolated rootless reader, separate registry pull identity, encrypted evidence store, four pinned readers and current databases | Issue read-only scope for exact tenant, repositories, platform and digests. Set quotas and expiry | Signed inventories, original reports, concurrency measurements, disagreements and adjudicated affected and corrected controls per engine |
| Grype | Validate all bounded readers against the same immutable snapshot before changing any ceiling | Encrypted read-only versioned volume, separate maintenance identity, quota, rollback copy and scratch | Storage, feed and security owners approve [capacity, schema and failure tests](grype-storage-review.md) and signed revision | Exact reader compatibility, concurrent resource use, no writes, revocation, crash recovery and publisher provenance |
| Intelligence | Extend supported package records and signed revision coverage | Approved upstream mirror or authenticated offline transfer, trusted time | Authorize publishers, revision pins, retention and signed workload scope | Separate reviewers freeze supported versions, prerequisites, backports and controls. Grade the 200-case corpus blind and retain unresolved cases |
| Candidate and recovery | Extend signed private dispatch and resolver coverage beyond the closed Python jobs | Disposable worker, approved source digests, wheelhouse, signed base, synthetic transactions and original backup | Separate issuer, builder, assessor, release and human approval identities. Retain the reviewed repair digest | Match the exact trial, verify candidate and restored inventories, controls, performance and functionality. Block on missing engines, new risk or failed recovery |
| EL9 and UBI | Keep the RPM and container paths separate from APT qualification | Approved standalone amd64 guest within 8 GiB, BaseOS mirror, vendor key, advisory, fixed RPM, kernel, initrd, UUID, UBI digest and entitlements | Approve media and separate success and failure permits | Vendor-supported backport, reboot, application, candidate and independent recovery evidence |

Keep the tested source revision, approval IDs, image identities, expiry and evidence hashes together. Return a signed result or a specific missing prerequisite per gate. No production action belongs to this exercise.


## Next site decisions

Use the 17 named rows below as the sign-off register. Each remains open. Engineering can exercise public regression and replay paths here. Site authority, custody and independently observed system behavior cannot be created by the same builder.

1. **Infrastructure owner** — Provide an authorized private runner and an approved private repository or existing private qualification context. The worker-isolation and advisory workflows check repository visibility. Scheduled pin review additionally requires the approved event and branch. Do not change repository visibility, copy restricted data or remove guards to make checks run. The current hosted workspace has a 2 CPU quota, 8 GiB memory limit, roughly 0.6 GiB free durable workspace and no local Podman. Public GitHub rootless jobs are separate.
2. **Storage, feed and security owners** — Provision the [encrypted Grype volume and reader review](grype-storage-review.md#explicit-storage-approval-for-the-same-snapshot-on-both-readers), plus independently maintained Trivy, Clair and optional native data for the same approved validity window. Record exact approved digests, reader compatibility, validity, reserve, measured peak usage, signing custody and rollback decision. The 2 GiB reader policy is internal and configurable with approval. This workspace lacks the dedicated volume and private keys. Do not activate either measured public snapshot as customer data.
3. **Change manager and independent lab owner** — Supply one pull-only registry grant for the exact platform manifest, the current signed application association, both source files and locks, authorized wheel hashes, an independently reviewed service test contract and separate builder, recorder, scanner and assessment identities. Preserve each scanner report and complete inventory separately for original, candidate and restored original. Verify the same approved configurations and feed versions across phases. Reconcile conflicts, new findings, runtime deltas, application transactions and recovery before signing any disposition. Keep a rejected candidate isolated. Approval to build cannot authorize release.
4. **Independent adjudicator** — Freeze inputs and reference decisions for [the 20-case intake](qualification-review.md) before the operator run. A different reviewer signs grades. Missing evidence leaves a case pending.
5. **Other site owners** — Rootless production and database gates need site installation, reboot, tenant soak and restore authority. Kubernetes, OpenShift and runtime gates need actual enforcing platforms and a separate sensor operator. Linux, Windows and the three virtualization gates require licensed lab access and independent inventories. AI, compliance, identity, disconnected and security gates require the specific hardware, content rights, credentials, offline media or written assessment authority in their individual rows. No resource purchase is authorized. Storage rates, licenses, CI billing and assessor time depend on site agreements and were unavailable. No cost is assumed to be zero.

## Current evidence and next decisions

All 17 gates are open. No recorded simulation, hosted workflow or locally held signing key can supply an independent site approval. Pair each row with the same gate below for the required environment, exact tests, evidence names, permission level and responsible signatory. Each owner must authorize the environment, capture the missing evidence and obtain independent review against the exact tested tree.

| Gate | Available engineering evidence | Owner's next action and missing proof |
|---|---|---|
| podman | Hosted rootless evaluation and image trials | Linux operations must prove installed host confinement, reboot persistence and private network limits. |
| kubernetes | Rendering and policy tests | Cluster security must demonstrate enforced egress and worker disruption recovery on the target cluster. |
| openshift | Restricted profile design | Platform security must supply actual admission, assigned UID and disruption records. |
| runtime | Event validation tests | Sensor administrator must prove signed delivery, isolated custody and detection of loss. |
| database | PostgreSQL queue, isolation and recovery tests | DBA must run site soak, independent restore, rotation and failover. |
| scanners | Public synthetic matrix and separate partial native package exercise | Detection assessors must provision accepted snapshots, pin per-engine inventories and measure adjudicated paired workloads. See [storage review](grype-storage-review.md). |
| linux | Disposable APT guest exercises | Patch manager must supply approved EL9 media, vendor mirror, entitlement, package identity and backport evidence. |
| windows | Servicing model only | Servicing owner must authorize licensed guest and reconcile online and offline records. |
| vmware | Inventory contract only | vCenter owner must bind guest and snapshot identities and test replacement. |
| nutanix | Inventory contract only | Prism owner must provide paged live inventory and verify missing and foreign identifiers. |
| kubevirt | Guest association contract only | Virtualization lead must prove UID continuity and replacement detection. |
| ai | Inert artifact checks | AI owner must supply licensed device environment, independent runtime measurements and model validation. |
| compliance | Configuration and policy regression tests | Control assessor must license profiles, compare actual results and document omitted rules. |
| identity | Local authorization and replay tests | Identity custodians must run real broker, smartcard, revocation and tenant tests. |
| remediation | Two-role build barrier, signed lab receipts, transaction and recovery tests | Change manager must authorize the same linked workload through isolated identities. Independent assessor must verify all three states, rollback and failure handling. |
| disconnected | Bounded media and signed activation regressions | Air-gap administrator must prove transfer, upgrade, restore and rollback without egress. |
| security | Automated static, secret and dependency checks | Independent assessor and counsel must approve scope, review findings and retest residual risk. |

## One administrator handoff for the 17 outstanding gates

**All 17 external decisions are open.** The classifications below describe
the implementation available for each exercise. Obtain approval and evidence
for the exact revision under evaluation. A missing prerequisite blocks that
exercise. Do not sign an incomplete exercise. Keep the remaining engineering
work with the development team.

* **Implemented and internally tested** — database. The disposable two-tenant
  lab covered recovery, isolation, authenticated dashboard access, rotation,
  sustained partial jobs and audit integrity. Site failover and operational
  objectives still require the DBA exercise below.
* **Implemented, awaiting external validation** — podman, kubernetes,
  openshift. Deployment profiles and preflight checks exist. Provision the
  specified environments to test enforcement, restart and disruption. For
  Podman also provision a private Linux x64 runner labelled krino-rootless
  with the protected krino-rootless environment, Go 1.27.5 and verified
  preloaded modules. Dispatch Worker isolation on main for the rootless job.
* **Partially implemented** — runtime, scanners, linux, windows, vmware,
  nutanix, kubevirt, ai, compliance, identity, remediation and disconnected.
  The rows below describe the required end state. Details of the missing
  components follow the table. Do not interpret a credential, manifest,
  inventory, imported assessment or a lab client as an operational integration.
* **Blocked** — security. Independent assessment needs a separately
  authorized reviewer, agreed rules of engagement and an isolated deployment.
  Require a second review of all 87 Gosec dispositions and the exact raw sites
  in the [private review](gosec-review.md). Require the Validation gosec job
  in repository protections and review any changed annotation or hash.
* **Not started in this evaluation** — independent penetration work,
  production signing, release authorization and externally observed four-engine
  accuracy trials. These are outstanding parts of the named gates above.

Use a dedicated protected test tenant for remediation. Allow more than 77
seconds of authorization after reservation for the test and recovery window.
Ensure the separate runner expires locks and restores on client loss.
Keep original test and restoration logs and independently observe the final
baseline digest and health. Stop on an unconfirmed restoration.

The checklist uses the exact gate and artifact names printed by
`scripts/acceptance.py requirements`. Append `.evidence` to each artifact
name. These are proposed qualification environments. Support requires
separate implementation and acceptance evidence.
Record exact patched versions, image and feed digests, credentials by
role only, OS build, hardware, time source and license approvals with each
exercise. Use vendor-supported security patches in the indicated series.
If an adapter or version combination is unavailable, leave its gate
blocked. Never grant additional privileges to make the test pass.

First provision two independent test tenants and two clean Linux amd64
hosts or VMs (start with 4 vCPUs, 8 GiB RAM and 40 GiB SSD per host).
Use one for restore or independent observation. For scanner and scale
tests, provision a separate storage volume with room for both cache
states plus all uncompressed databases, traces and a restore copy.
Approve the exact corpus, service objectives, accuracy thresholds,
resource budgets and recovery objectives **before** collecting results.
Use approved synthetic business data, unique test credentials and PKI,
no production access. Obtain legal approval of licenses, data rights,
attribution and redistribution for the exact artifacts, including any
open-source tools, before transfer. If a required license is unavailable,
mark the gate blocked.

Each row identifies the required software, rights and responsible
reviewer. Use one signed record per row. The
reviewer must observe or independently reproduce every required outcome.
Fail a gate on an unexpected permission, missing negative control, wrong
identity, stale content, incomplete evidence or missed agreed objective.
Leave unperformed checks blocked. Neither status may be signed as a pass.

| Gate | Infrastructure and permissions | Software and licensing | Administrator procedure and pass criteria | Evidence to review | Required evidence names | Reviewer |
|---|---|---|---|---|---|---|
| podman | Linux operator with subuids, subgids, cgroup v2 delegation and private database network | Linux cgroup v2, rootless Podman 5.x, approved OS and OCI software | Run the rootless check, install the verified archive and submit a tenant job. Reboot and observe recovery. Require effective restrictions, credential separation and denied unapproved egress. | Rootless preflight, successful worker job, actual UID, limits, restricted egress and restart | rootless worker restrictions restart | Linux operations lead |
| kubernetes | Namespace administrator with restricted admission, enforcing CNI and read-only observer | Kubernetes 1.35, matching kubectl, Kustomize 5.8.3 or Helm 4, enforcing CNI, approved component licenses | Apply rendered configuration in a restricted namespace. Test both job and stream profiles, remove a worker, suspend and resume the schedule. Observe one current assessment per due slot, scoped credentials and zero cross-tenant access. Verify actual CNI denials. | Ready pinned pods, allowed database and denied other traffic, approved schedule through worker, disruption recovery | pods policy handoff disruption | Cluster security lead |
| openshift | Project administrator with restricted-v2 and no additional SCC grant | Licensed OpenShift 4.20, matching oc and supported CNI | Repeat cluster exercise under restricted-v2. Check assigned UID, private volumes, seccomp and no supplemental SCC. Reject any fixed-root or broader grant. | Ready pinned pods, egress decisions, scheduled job and disruption logs, admitted SCC and assigned nonzero arbitrary UID on volumes | pods policy uid handoff disruption | OpenShift security lead |
| runtime | Separate sensor administrator with approved Falco deployment and isolated signing service | Supported Falco 0.x and matching approved kernel driver, licensed rule set | Inject a harmless test event and an intentional missing batch via the isolated sensor. Require scoped signatures, correct pod binding and visible stale/loss state. No core pod shares sensor privileges. | Key isolation, scoped event delivery and visible loss or stale batch alarm | isolation delivery loss | Runtime security lead |
| database | DBA with two disposable tenants, distinct worker and console roles, restore host | PostgreSQL 17.12 or later patched 17.x, matching pg_dump and pg_restore, TLS 1.3, Prometheus 3 and approved Alertmanager | Run the sustained lab on a disposable checkout, then the site soak separately. Rotate credentials, interrupt a job, test failover and recover to the second host. Require reconciled leases, signed history, rejected altered dumps, alert firing and resolution, measured service and recovery objectives. | Versions, negative isolation tests, restore and rotation logs, sustained queue timing, CPU, I/O, network and memory | migration isolation recovery rotation load | DBA and reliability lead |
| scanners | Registry pull-only test credential, Clair service and PostgreSQL, pinned feeds and engine versions and four isolated workers with cache volumes | OCI Distribution 1.1 registry, Trivy 0.77.0, Grype 0.122.1, Clair 4.x with its own supported PostgreSQL, Krino at the candidate SHA. Approve current patches, scanner licenses and advisory data rights. | Use authorized isolated paired workloads with independently adjudicated affected and fixed packages, backports, languages, OS families and architectures. Require identical digests per platform, four real runs with validated feeds, recorded disagreements and no clean status on interruption. Compare repeated cold and warm serial and concurrent trials against preapproved accuracy and resource budgets. | Same immutable vulnerable and patched digests per architecture, independent ground truth, raw per-engine findings, precision, recall, FP/FN, CPU, peak memory, storage, network and repeated sequential/concurrent cold/warm timings | registry clair postgres vulnerable patched truth accuracy resources timing | Independent detection and performance assessors |
| linux | Authorized Debian and RPM guests with read-only inventory access | Debian 12 or 13 and RHEL 9 test guests, dpkg 1.x and RPM 4.x, entitled vendor advisories | Freeze guest state. Compare installed versions and baseline results against the package managers and a separate read-only snapshot. Require exact architecture and backport handling. A pending install must prevent a complete result. | Exact installed versions including backports, vendor advisory comparisons and offline disk extraction chain | inventory advisory disk | Linux patch manager |
| windows | Licensed guest, servicing inventory permission and offline copy | Licensed Windows Server 2022 or 2025, matching DISM 10 and servicing content | On a disposable guest compare authoritative servicing state before and after patching and with a separately mounted image. Reject pending operations, ambiguous identities and wrong guest association. | Installed, pending and superseded packages compared with DISM and vendor records | inventory servicing disk | Windows patch manager |
| vmware | Dedicated vCenter inventory reader and snapshot reader. A separate lab operator makes the lifecycle changes. | Licensed vSphere 8, vCenter REST inventory, read-only VM account | Bind management UUID to separately collected guest and snapshot. Rename and replace the test VM. Require continued identity after rename and rejection of the replacement. | Each platform's management ID bound to independently acquired guest data, changed or foreign IDs rejected | mapping guest | Virtualization administrator |
| nutanix | Dedicated Prism inventory reader and test guest. A separate lab operator makes the lifecycle changes. | Licensed Prism Central with v3 VM API and supported AOS | Reconcile paged inventory with guest UUIDs. Require agreement with console records and a visible gap on missing pages or revoked access. | Each platform's management ID bound to independently acquired guest data, changed or foreign IDs rejected | mapping guest | Nutanix administrator |
| kubevirt | Namespace-scoped VM and instance reader and test guest. A separate lab operator makes the lifecycle changes. | OpenShift Virtualization 4.20 with kubevirt.io/v1 and subscription | Exercise a guest restart and replacement in a dedicated namespace. Require the expected VM UID, guest association and stale instance rejection. | Each platform's management ID bound to independently acquired guest data, changed or foreign IDs rejected | mapping guest | Virtualization security lead |
| ai | GPU lab owner with device reader and model publisher trust key | Supported NVIDIA GPU and licensed driver, compatible CUDA 12.x or 13.x, approved model and data licenses | Compare device, driver, runtime and toolkit against independent readings. Verify dependency inventory and inference exposure. Require trusted inert artifact acceptance and rejection of altered signatures. Never load model code. | Device and runtime versions, SBOM, valid and tampered inert model provenance and inference access controls | gpu dependencies provenance inference | AI security owner |
| compliance | Approved assessor with licensed STIG and CIS content and approved OpenSCAP version | Approved OpenSCAP 1.3.x or 1.4.x, XCCDF 1.2, OVAL 5, OSCAL 1.1.3, applicable DISA release and licensed CIS content | Run approved profiles on synthetic targets. Compare rule IDs and outcomes with independent assessor results. Validate profile signature and POA&M round-trip. Require missing, manual, exception and failed statuses to stay distinct. | Entitlement, profile signatures, actual XCCDF outcomes, missing rules and independent OSCAL and POA&M review | entitlement content execution review | Independent control assessor |
| identity | Test IdP administrators, OIDC client, SAML metadata, test smartcard reader, PIV credentials and CA revocation service | SAML 2.0 IdP, approved broker with OIDC 1.0 and RFC 8628, Ed25519 token signing, PKI, reader and licensed card middleware | Configure separate member and broker identities using the console guide. Test device, upstream assertion replay, wrong audience, swapped session, expired and revoked cards and tenant separation. Require independent broker logs and denials. A broker-only pass cannot establish native SAML support. | Interactive flows, replay and revoked credential denials and cross-tenant separation. Keep unavailable protocols open | oidc saml piv revocation separation | IdP and PKI custodians |
| remediation | Change authority, independent assessor and isolated workload rollback target | Independent lab runner implementing krino.lab/v1 over TLS 1.3, authorized disposable rollback target, licensed workload images | Sign one exact test order. Test disallowed changes, cancellation, lost reply and watchdog recovery. Observe actual baseline restoration. Require distinct rollout authority and independent post-change evidence before closure. A client response alone is insufficient. | Exact approval, candidate record, rollout, successful rollback and separately verified post-change evidence | approval test rollout rollback closure | Change manager and independent assessor |
| disconnected | Air-gapped administrator with signed offline media and independent anchors | Isolated Linux amd64 site, Python 3.11+, OpenSSL 3, approved offline mirror and licensed media | Verify installer out of band, stage, activate, migrate a restored copy and roll back without egress. Test revoked and expired content and rollback attempts. Require network trace, dependency inventory, custody records and complete recovery. | Transfer integrity, installation without egress, stale and rollback rejection, restored service | trust install feeds recovery | Air-gap administrator and release manager |
| security | Independent assessor under signed rules of engagement | Independently approved assessment environment, licensed test tools and signed rules of engagement | Review the consolidated matrix, source, authenticated tenant APIs, supply chain, deployment and recovery. Retest defects. Require written acceptance of residual risk, applicable licensing clearance and no unresolved release-blocking security defects. | Approved scope, findings and retest report with explicit residual risk decisions | scope independent retest | Independent security assessor and counsel |

For the sustained engineering replay run `scripts/test_platform.sh docker sustained`
from an authorized checkout with the locked dependencies, on a disposable,
otherwise idle Linux host. This tests saved assessment processing. Reserve
the separate scanner performance gate for actual workload measurements.
Measure external recovery against the site's agreed objectives, including
data loss, restart latency and audit continuity after a real interruption.

### Capabilities still unavailable for production acceptance

* Continuous scheduling publishes inventory. Full four-engine execution,
  live Clair integration, verified detection accuracy and general OCI
  compatibility beyond the bounded offline profile remain open.
* Management and guest exports are not general live hypervisor connectors.
  Windows collection, raw disk attachment, production GPU and inference
  assessment, Falco sensor deployment, licensed benchmark execution and
  complete independent control mapping still require integration and review.
* The broker handles upstream SAML. Native SAML, interactive browser
  dashboard sessions, hardware card assurance and external IdP interoperability
  are unqualified. The lab trial client needs a separate runner. Automated
  production rollout, verified rollback and independent closure are open.
* Cluster admission, privileged isolation, sustained capacity, disaster
  recovery objectives, production alert delivery and service upgrades need
  site tests. The evaluation excludes a production signer, external scanners,
  database services, production PKI, offline feed media, privileged agents,
  content entitlements and release authorization.
* Independent security assessment, product-wide ASVS and SSDF review,
  container vulnerability review, SLSA qualification, license and procurement
  clearance and any regulatory authorization remain external gates.
