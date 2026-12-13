# Krino threat model

Revision 3 · 2026-12-12 · Engineering review required at each trust boundary change.
This model covers the local product and planned services. The
[release matrix](release-readiness.md) tracks control evidence and exceptions.
No service, control or certification is implied solely by its presence below.

## Assets and actors

Protect source code, registry tokens, signing identities, customer inventories,
evidence originals, adjudications, tenant data, availability and deployment
authority. Threat actors include an untrusted artifact publisher, a compromised
supplier, a malicious tenant, an overprivileged insider and a compromised worker.
Trusted operators must still be constrained by policy. Each input owner can
misstate scope. A locally computed checksum binds bytes but cannot authenticate
a producer. Preserve the authoritative copy separately.

## Boundaries and abuse cases

**T1 · Supplier to private build and update infrastructure.** Source changes,
dependencies, tool binaries, feed revisions and OCI bases enter from separate
publishers. Substitution, stale mirrors and rollback could falsify results.
Retain immutable references, source and licensing records. Check freshness and
integrity independently. Separate read-only untrusted build jobs from signing
and deployment. Keep signing keys outside workers. Quarantine inconsistent
inputs and require offline verification before promotion. See CI, FEEDS and SUPPLY.

For the private offline regression, the read-only refresh job can propose
a new lock. It cannot authorize its own candidate. Disallow bearer redirects
and reject divergent layers, archive substitution, rollback or same-time
replacement. A compromised publisher or merged malicious lock is still a
risk. Require separate repository review. Use private, owner-controlled
storage and a trusted clock. Evidence authentication binds the scope and
external revocation generation. Keys must never live beside the ciphertext.
A compromised worker or compromised host can still falsify new evidence.
See [offline controls](multi-engine-performance.md#offline-regression-feed-maintenance).

**T2 · Registry or artifact to worker.** Images, nested archives, VM disks,
package metadata, model files and scanner output are hostile. Potential effects
include traversal, shell injection, excessive expansion and parser failure.
Use disposable least-privilege workers, isolated scratch storage, file and
resource budgets, denied outbound traffic by default and explicit cancellation.
Do not deserialize executable model formats in the core. On failure, preserve
bounded diagnostic references and mark incomplete coverage. See ENGINE, INPUT
and JOBS.

**T3 · Worker or local file to report consumer.** A compromised producer can
drop an expected run, duplicate claims, claim a fix, supply hostile markup,
or point to a different asset. Require scope from a trusted inventory, bind
it to authenticated receipts and preserve original bytes in restricted
storage. The default offline path checks the supplied manifest. The optional
[verified path](unified-reporting.md#verify-a-signed-snapshot-against-independent-coverage)
pins an Ed25519 producer to operator-controlled scope and time limits. Protect
the policy, key, invocation and clock independently of the worker. Full-policy
gaps fail the gate even on a filtered view. Reviewer and producer keys must
differ. Residual risks include dishonest signers, rollback of trusted policy,
in-window replay, unverified feed contents and shared key custody. Both
paths cap input, separate coverage from evidence, escape HTML and guard spreadsheet
cells. Authorize the full export scope before use. Protect output files as
sensitive data. Do not approve changes based on an export. See REPORT and EXPORT.

**T4 · Client to control plane and external services.** Untrusted users,
automation and callbacks cross tenant and network boundaries. Risks include
identity spoofing, cross-tenant object/property access, SSRF, forged webhook
events, abusive requests and credential leaks. Require authenticated sessions,
tenant-bound queries, least privilege, quotas, endpoint policy, TLS verification,
redaction, anti-replay controls and immutable audit events. Use short-lived
credentials scoped to each connector. Revoke and rotate after suspected
disclosure. See ACCESS, API and CONNECT.

**T5 · Service or queue to databases and backups.** A worker must not be able
to rewrite approvals, poison another tenant's cache, replace evidence or
erase history. Require tenant partitioning through cache, query, export and
restore, parameterized operations, encrypted backups, append-only decisions,
bounded retries, atomic migrations and tested restore. Quarantine stale jobs
after rollback. Record recovery time and data loss in a restore drill. See DATA,
JOBS and HISTORY.

**T6 · Core to privileged runtime, build and remediation components.** Treat
both candidate software and telemetry as untrusted. A runtime grant, host
mount or shared socket can turn a compromised worker into host authority.
Isolate privileged sensors and workers from core identities. Require separate
human approval bound to target, digest, tested change and expiry. Verify
rollback before applying changes. Missing or interrupted evidence must not
permit approval. Revoke the worker identity and stop promotion on failure.
See DEPLOY, VERIFY, KUBE and RUNTIME.

## Review and response

For every affected boundary, record data classification, caller, operation,
identity, required permissions, failure behavior and test ID in the matrix.
Security engineering reviews residual risk before promotion. Operations owns
isolation and recovery. Preserve restricted evidence, suspend unsafe exports
or changes, rotate affected identities and reconcile from authenticated inputs.
Require an owner, rationale, scope, compensating control and expiry for any
exception. No risk exceptions are approved in this revision.

## Saved assessment workspace · 2026-12-13

T3 extends to offline dashboard scripts, browser printing and spreadsheets.
Trusted code alone receives a CSP hash. Embedded portfolio JSON is escaped
and inserted as text. The file carries its own policy so an attacker who
can rewrite the file can replace the policy too. Protect distribution and
verify original evidence separately. Excel data is inline text. A downloaded
original from the service may contain sensitive vendor fields. Authorize
custodians separately. Never serve original content inline.

T4 covers the optional Linux loopback service. A private client CA plus a
unique key pin selects one tenant and role. No anonymous route, token or
client-controlled tenant selector exists. Check the certificate lifetime
on requests, host, origin on writes, revision, snapshot, finding and role.
A trusted administrator can misassign identity or input data. Compromise of
the shared process affects all loaded data. A certificate alone cannot verify
that two distinct people control two keys. Require independent provisioning,
OS isolation and short lifetimes. The service needs restart for key changes.

T5 covers a bounded, owner-private review log with atomic replacement and
exclusive directory locking. A privileged local writer can delete, roll back
or rewrite it. Use independently protected backups and an external audit sink
before production. Decisions cannot invoke workload actions across T6.
See [operations and limits](assessment-console.md).

## Lifecycle and recovery · 2026-12-13

T4 includes tenant-local owners, exception requests, closure claims and
certificate rollover. Membership is derived from the verified TLS client
key, optional exact URI SAN and server-side configuration. Key retirement
uses the trusted server clock. Review both old and new credentials during
a rotation. A local deny list needs a restart and independent PKI revocation.
A compromised issuer, administrator or shared workstation remains a risk.
Never infer independence of people from possession of separate certificates.

T5 includes recovery media. Archive encryption and authentication bind
tenant and snapshot. Independently retain the expected ciphertext digest
and event count to detect substitution with an earlier valid backup.
An attacker controlling both the archive and trusted register can replay
older records. Current local logs remain dependent on OS protections.
A recorded SHA-256 cannot prove the content, availability or authenticity
of external closure evidence. Require independent review and separate
evidence retention. No review event crosses the T6 execution boundary.
