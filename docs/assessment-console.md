# Assessment workspace

## Read a finding

Open a vulnerability and check the application, component and response. **Executive** separates the likely harm and priority from the immediate protections. Expand **Exposure, delays and verification** for the evidence limits and functional test. **Priority factors and coverage** separates reporting engines from engines with complete checks. A partial engine can report a finding without proving the full image was covered. Use **Administrator** to inspect change and rollback guidance and **Security engineer** for evidence. A scanner proposal needs separate review before a candidate can be approved.

## Start with an offline dashboard

Build from the private checkout with the Go version in go.mod. Run the
following from its root in a private directory tree. The example uses
synthetic records. Use fresh output names to avoid overwriting old reports.

```sh
umask 077
CGO_ENABLED=0 make build
bin/krino import-results --input testdata/results.json --output snapshot.json
bin/krino report --snapshot snapshot.json --format dashboard > dashboard.html
bin/krino report --snapshot snapshot.json --format xlsx > assessment.xlsx
```

Open the dashboard locally with JavaScript enabled. It embeds the normalized
portfolio and makes no network requests. Use the existing static HTML format
if scripts are prohibited. Treat each file as private data. After export,
filesystem access controls protect it and copies cannot be revoked.
An application filter changes the displayed scope. Never use it for authorization.
For a signed input use the [verified reporting flags](unified-reporting.md).
Signature status reflects the verification time. A report is a snapshot and
does not update when a review expires or a key is revoked.

- Choose **Start here** for guided coverage, findings and review steps.
  The Applications section opens a filtered finding list or the incomplete
  runs for that application. The bar shows the fraction of its instances
  ranked high or urgent, independent of coverage. Inspect both together.
- Press / to search for tasks. Try “How do I review my risks?”.
  Search uses local keywords. Open All tools to review workload groups.
- Scan a workload explains how to import already saved data. Live scanning is
  unavailable here. Check Engine coverage for timeouts, missing engines,
  partial assessments and unsupported inputs. Counts include all supplied
  workloads and all expected runs for the scope.
- Choose Findings, select an application and choose Disagreements.
  Open a finding and expand an engine for its reported ID, disposition,
  severity, EPSS, change, impact, priority, feed, lineage and source hash
  when present. A common advisory ID or multiple sources do not prove
  correctness. Original report bytes require the separate custodian role.
- Verify a fix opens the review queue. Compare proposed actions by advisory
  and affected instance count. A conflicting fix cannot enter testing review.
  Only the authenticated service can record review decisions. See [case management](#case-management).
- Check compliance shows evidence readiness. Kubernetes, VM and AI views
  filter saved workload kinds, count gaps and present review reminders.
  No cluster, disk, model or compliance test runs in this view. Missing
  evidence cannot establish that a control passed.
- Export opens the browser's print or Save as PDF path. The printable view
  includes the assessment scope, coverage and technical evidence. Export
  uses the whole supplied scope even when a table is filtered. The Excel
  workbook contains an overview and a filterable Evidence sheet. Cells are
  inline text, including version strings and untrusted formula-like content.
  Use JSON for automated analysis. Exported reports exclude the local
  review history and raw report objects. A separate authenticated history export is available.

The example should show three instances, two high-priority reviews, one
disagreement and five of eight runs complete. The CLI still exits nonzero
after writing incomplete reports when `--require-complete` is set. A signed
policy gap anywhere also fails verified mode. Keep checking exit status.

### Review order

This initial policy orders human attention. It has no deployment authority.
A signed false-positive decision is marked Reviewed. Critical severity,
an act or act_now source priority or EPSS at least 50% means Urgent.
High severity or EPSS at least 10% means High. Other claims with unknown
severity, incomplete coverage or a recorded disagreement need Review.
The remainder are Routine. Severity and EPSS use the largest supplied values.
Missing values remain unknown. Thresholds are engineering defaults awaiting
calibration. The native prioritization engine is unchanged. Dates, KEV,
SSVC, reachability, runtime context, privilege, blast radius and business
impact still need independent validation for a production decision.

## Optional private Linux service

Use one dedicated non-root account on a managed, single-user workstation.
The service binds IPv4 loopback only. Do not expose it with a port forward,
proxy, Ingress or public service. No remote administration endpoint exists.
Run one instance per state directory. For stronger isolation dedicate a
separate OS account, data directory and process to each customer.

An administrator must issue a server certificate with IP SAN 127.0.0.1 and
a matching unencrypted private key protected by the local OS. Supply a
dedicated client CA bundle. Issue distinct short-lived client certificates
with clientAuth EKU and unique keys. Provision browser trust and private keys
through the organization's PKI. Never use shared keys or disable verification.
Record each client public-key pin from an independently verified certificate.

```sh
openssl x509 -in client.pem -noout -pubkey | openssl pkey -pubin -outform DER | openssl dgst -sha256
```

Use the 64 lowercase hexadecimal digits in the output. All configured files
including the configuration, inputs and public certificates must be private
regular files with absolute paths and no group or other access. Use mode 0600
or 0400 and trusted parent directories. State must be a separate pre-created
directory owned by the account with mode 0700 on a local filesystem supporting
directory locks, atomic rename and fsync. Use encrypted storage. Example
configuration with deliberately invalid placeholder pins follows.

```json
{
  "schema": "krino.console/v1",
  "port": 9443,
  "certificate": "/srv/krino/config/server-chain.pem",
  "key": "/srv/krino/config/server.key",
  "client_ca": "/srv/krino/config/client-ca.pem",
  "state": "/srv/krino/state",
  "tenants": [{
    "id": "demo",
    "results": "/srv/krino/input/results.json",
    "members": [
      {"id": "reader", "role": "viewer", "spki_sha256": "READER_PIN"},
      {"id": "planner", "role": "analyst", "spki_sha256": "PLANNER_PIN"},
      {"id": "reviewer", "role": "approver", "spki_sha256": "REVIEWER_PIN"},
      {"id": "archive", "role": "custodian", "spki_sha256": "ARCHIVE_PIN"}
    ]
  }]
}
```

Omit unused members. Configure exactly one `results` or `snapshot` path per
tenant. Results use the [saved exchange](unified-reporting.md#import-saved-scanner-results).
Snapshot mode supports mixed workloads and has no embedded originals.
The service presents unsigned evidence. It does not verify producer signatures
or signed coverage policies. Use the verified offline CLI for release checks.
Trust the administrator's file-to-tenant assignments and ensure inputs never
contain credentials. Client authentication does not authenticate input claims.

```sh
bin/krino console --config /srv/krino/config/console.json
```

Visit https://127.0.0.1:9443/ with an assigned client certificate. TLS 1.3
and a unique pinned client key are mandatory. Assignment is server-side.
No browser selector, request parameter or role header can switch tenants.
The four interactive roles share normalized evidence and review history within the assigned
tenant. Grant the entire tenant's read scope only to authorized personnel.

| Role | Additional permission |
|---|---|
| viewer | None |
| analyst | Set a tenant analyst as owner and a deadline, request testing, request an exception, submit evidence or reopen a case |
| approver | Review testing, exceptions and closure evidence with a distinct identity and key, or reopen a case |
| custodian | Download exact embedded source objects by SHA-256, including vendor fields omitted from the normalized view |

Separate the analyst and approver as people. Restrict custodian assignments
and inspect the source data classification first. Testing approval does
not authorize execution or closure. A fresh assessment has a separate queue.
Never reuse actor IDs. The optional enterprise certificate settings below
are independent of application filters. No online revocation check, OIDC,
SAML, identity provisioning or cross-host session service is included.

### Monitoring without report access

Assign a separate client certificate and the **monitor** role to a local
scraper in each tenant. This role can only GET /ready, /health and /metrics.
It cannot read the console, exports, source reports, decisions or history.
No interactive role can access /metrics. All calls still require the same
TLS 1.3 certificate, pin, origin, validity, tenant and admission checks.

The Prometheus text response contains assessment capture and scraper
certificate expiry times in Unix seconds, incomplete scanner runs, review
events and capacity. Busy responses, rejected transitions, committed events
and store failures are tenant-local counters that reset on restart. These
signals omit identifiers, paths, credentials and review content. A blocked
store or saturated service returns 503. Alert on missed scrapes, rising
failure counts, approaching capacity, stale assessments and expiring pins.
Use a protected local collector. Do not forward the client key.

Set top-level `"log_events": true` for JSON events on standard error
about committed decisions and store failures. This is off by default.
Records omit tenant, actor, client, targets and reasons. They support
operational investigation, while the private ledger remains the decision
record. Protect and rotate stderr separately.

### Local interface and recovery

- Authenticated GET /health and /ready return 204 when the loaded tenant
  can be served. These do not validate feeds, disk space or scanner status.
  GET /assessment.json, /assessment.csv and /assessment.xlsx download the
  current portfolio. GET /source/{sha256} requires custodian access.
- POST /decision requires a same-origin Origin, X-Krino-Intent set to
  review and application/json. The UI sends the snapshot digest, revision
  (event count), zero-based portfolio index, subject (identity and proposal
  hash), action, action-specific fields below and a printable reason up to
  256 bytes. Never put secrets in reasons. There is no generic edit endpoint.
  A 409 requires reloading and checking the current review history. A 503
  indicates saturation or a storage failure. Never retry a write blindly.
- The service admits four concurrent handlers with bounded request bodies
  and timeouts. It allows up to eight configured tenants and 128 member
  records each. A log holds up to 4,096 events per tenant and snapshot.
  Reaching capacity requires operator review. These are ceilings, not sizing
  recommendations. Apply OS memory, CPU, disk and connection limits.
- Stop with SIGTERM before changing configuration or backing up state.
  Preserve the original input bytes, review log, identity mapping and
  revision together in encrypted, versioned, access-controlled storage.
  To restore, stop the service, verify the trusted backup and revision,
  restore matching data and permissions, then check readiness and compare
  event history with the independent record. Treat missing files as a
  potential loss. Without an external checkpoint, a missing log looks like a new queue. Corrupt or mismatched
  logs prevent startup. Local records are neither tamper-proof nor protected
  from rollback by a privileged host administrator.

### Repeatable local tests

```sh
go test -race -count=1 ./internal/console ./pkg/report ./cmd/krino
CGO_ENABLED=0 make build
python3 -B scripts/console_browser.py --outputs /tmp/krino-demo-new
```

The optional scripted UI test requires Python Playwright and a compatible
Chromium executable. Use a fresh output directory. It exercises synthetic
data with the browser offline. The Go suite starts a disposable loopback
TLS server with ephemeral credentials and two synthetic tenants. Live
enterprise PKI, cluster and independent security gates remain in the
[release matrix](release-readiness.md).

## Case management

Open Remediation in an authenticated session. Select the affected instance.
Each decision requires a reason. Keep sensitive content in the authorized
external system of record. All dates use YYYY-MM-DD and include the full
day in UTC. The server clock controls transitions. Refresh the page to
see other reviewers' decisions, new deadlines and expired exceptions.

| Step | Rules enforced by the service |
|---|---|
| assign | An analyst sets `owner` to a current analyst ID in the same tenant and `due` to today or later. Reassignment is blocked for pending decisions and closed cases. |
| request / approve / reject | Preserve the existing testing workflow. If assigned, only the owner may request testing. Only a different approver may decide it. |
| exception / grant / decline | An assigned owner requests a temporary exception with `until`. The approver must repeat that date. A pending request or grant expires automatically after that UTC date. The original deadline stays visible. A grant pauses testing requests without suppressing the finding. |
| evidence / return / close | After testing approval the assigned owner records `evidence`, the lowercase SHA-256 of a separate retained closure artifact. A different approver checks the artifact independently, then re-enters its hash to close or returns the claim for correction. The source, subject and snapshot hashes cannot substitute for new evidence. |
| reopen | An analyst or approver may reopen a closed case, rescind a temporary grant or withdraw an exception or testing request. A fresh testing decision is required. |

Only undisputed proposals can enter this workflow. It neither runs tests
on workloads nor reads an external evidence URL. The service checks the
recorded hash, role, actor, key, subject and revision. It cannot establish
what the referenced artifact proves. **Closed by review** records a human
attestation. It never changes vulnerability status, counts, coverage,
signed false-positive decisions or release gates. The assessment retains
the original evidence. Review deadlines and overdue cases independently.

Use the history disclosure on the case or Export → Review history (JSON).
Authenticated GET /history.json supplies the tenant, snapshot SHA-256 and
chronological `krino.history/v1` events with reason, actor, timestamp,
index, subject hash and applicable fields. Key fingerprints are omitted.
Use the matching assessment JSON and its original ordering to resolve
indices. This export is sensitive and unsigned. Preserve it in independently
controlled storage. Use the encrypted archive below for recovery.

## Enterprise certificate binding and rotation

The existing private client CA and SPKI pin remain mandatory. A member
can additionally require an exact URI subject alternative name with
`"uri": "spiffe://identity.example.invalid/people/reviewer"`. Use
`"require_uri": true` on a tenant to require URI bindings for every member.
The allowed identifier syntax is a lowercase spiffe or https scheme and
host, then a case-sensitive path of simple segments. No query, fragment,
empty or dot segments, ports or escapes. The certificate must have one
URI SAN matching the configured value. There is no discovery or network
lookup. This is local mapping of CA-issued identities. Confirm issuance
and revocation with the enterprise PKI administrator.

1. Stage a replacement key on the same member with `next_spki_sha256`
   and an RFC 3339 `retire_at` for the original key. Both pins must be
   unique across the service. The replacement works immediately. The old
   key stops working at the boundary, including on existing connections.
2. For a compromised certificate add its lowercase DER certificate SHA-256
   to the top-level `revoked_cert_sha256` array. Compute with
   `openssl x509 -in client.pem -outform DER | openssl dgst -sha256`.
   This denies that leaf only. Remove compromised keys entirely and revoke
   them through the issuer. Never use an overlap for compromised keys.
3. Stop the service, run preflight, restart with the reviewed configuration
   and test each assignment. Configuration changes require restart. After
   cutover, promote the new pin to `spki_sha256` and remove both rotation
   fields. Keep the same actor ID and URI across the change.

## Independent review checkpoints

Stop the console. Verify the event history with independent records.
Run `bin/krino console-state --config "$CONFIG" --tenant demo checkpoint`
to emit the event count and SHA-256 of the canonical ledger including the
tenant ID, snapshot digest and private key fingerprints. Protect this JSON
in an independently controlled revision register. Install the returned object
as `checkpoint` on that tenant in a separately protected configuration.
Preflight, service startup, archive checking and restoration then verify
that prefix. A valid later append is allowed. A missing, truncated, altered
or foreign prefix fails validation. Test restoration in an empty directory
using the original checkpoint and separately trusted encrypted archive hash.
For multiple missing histories, recover one tenant at a time with its own
recovery configuration, then preflight the complete original configuration.

Repeat after accepted changes. Later unanchored events can still be lost or
modified. A checkpoint in attacker-writable configuration offers no protection
against replacing that configuration. Never issue a replacement checkpoint
to bypass a mismatch. Retain each snapshot and its checkpoint together.
A new assessment starts a different ledger.

## Offline upgrades and encrypted recovery

Stop the service first. Run as the state owner. Use trusted absolute paths
and verify the new binary's digest and provenance through a separate trusted
channel. Preflight acquires the service lock and validates current server
credentials, identity configuration, saved evidence and active review
ledgers. It binds no port and writes no state. An optional checkpoint detects missing or altered anchored events. Later
events require comparison to independent records.

```sh
bin/krino console-state --config "$CONFIG" preflight
bin/krino console-state --config "$CONFIG" --tenant demo --key "$KEY" --archive "$ARCHIVE" backup
sha256sum "$ARCHIVE"
```

Use a dedicated, randomly generated 32-byte binary AES key in a private
file. Provision it through managed secret storage and keep it separate
from the backup, service credentials and state. Retain the encrypted
archive's SHA-256 in an independently trusted version register with its
tenant, snapshot digest, expected event count and date. Do not recompute
the trusted expected digest from a potentially altered restore source.
Backup uses AES-256-GCM with a random nonce and binds the archive version,
tenant and exact normalized snapshot digest. Each archive contains one
nonempty active review ledger, including its audit key fingerprints.
Protect original inputs, prior snapshots, configuration and secrets through
separate backup procedures. The destination must be new and support hard
links and sync. No automatic retention or backup scheduling is included.

```sh
bin/krino console-state --config "$CONFIG" --tenant demo --key "$KEY" --archive "$ARCHIVE" --expect-sha256 "$TRUSTED_HASH" check
bin/krino console-state --config "$RECOVERY_CONFIG" --tenant demo --key "$KEY" --archive "$ARCHIVE" --expect-sha256 "$TRUSTED_HASH" restore
bin/krino console-state --config "$RECOVERY_CONFIG" preflight
```

Use a new private state directory in the recovery configuration, with
matching tenant IDs and inputs. Check authenticates and replays the log in
memory. Restore requires the trusted SHA-256 and refuses to overwrite a log.
After any failure inspect the destination before retrying, especially on a
storage sync error. Compare event counts and history to independent records
before accepting writes. Test client certificates and readiness on the
replacement process. Keep the previous verified binary, configuration and
state together until recovery is accepted. Older releases may reject newer
events. Do not downgrade against a changed ledger, discard later events or
disable verification to recover service.

## Interactive device sign-in on a managed workstation

Use an approved issuer supporting OIDC over the RFC 8628 device grant,
a dedicated certificate-bound managed client and a protected terminal.
This profile performs one read of an independently chosen assessment.
No console listener is added. It runs on the client workstation, keeping
issuer egress out of the restricted server deployment.

```sh
umask 077
krino device-report --config /run/private/workstation.json --output assessment.json
```

Confirm the displayed verification URI matches your administrator's
approved page. Open it in the trusted browser, enter only the short code
from your own terminal, verify the client identity and approve the
requested read. Do not share the code or record the terminal. Cancel with
Ctrl-C. Credentials, device tokens and refresh tokens must never be pasted
into the CLI. Start again on expiry. Output is a new private JSON file.

Use a regular owner-private profile with these required JSON fields.

| Field | Value |
|---|---|
| schema | krino.device/v1 |
| federation | Same exact issuer, audience, client_id and ed25519_keys as the console |
| subject | Exact enrolled federated_subject of this user |
| device_endpoint, token_endpoint, verification_uri | Three distinct fixed HTTPS URLs under the issuer path, with no query or fragment |
| issuer_ca, console_ca | Absolute paths to separate private PEM trust files for issuer and local server |
| certificate, key | Absolute private paths to the enrolled TLS client certificate and workstation key. Never export a hardware token key |
| console_port | Local 127.0.0.1 TLS port, 1024 through 65535 |
| snapshot_sha256 | Independently approved assessment digest, lowercase hex |
| current_stream | Optional true for digest-bound current stream downloads |

All files and parent directories must be controlled by the administrator
or intended user. Only trust an issuer authorized to see the client
certificate. Require TLS 1.3 at both services. Redirects, discovery,
proxies, link traversal and provider-selected endpoints are disabled.
Device authorization requests include openid and krino scopes and a
fresh 256-bit nonce. The device endpoint returns device_code, user_code,
verification_uri, expires_in (at most 900 seconds) and optionally interval.
Use uppercase alphanumeric user codes with optional hyphens. Pending and
slow_down responses contain only error. Require the issuer to return the
same nonce inside its EdDSA ID token with typ JWT, pinned kid, iss, sub,
string aud equal to client_id, iat and exp. ID tokens must be issued
during this grant with at most 300 seconds of validity.

The token response contains id_token, access_token, token_type Bearer,
expires_in up to 300 seconds and optionally scope krino. The separately
verified access token must follow the managed-client profile below.
Disable additional claims and refresh tokens on this client. Both TLS
services must verify the client. Neither a caller nor an IdP supplies a
Krino role. Access tokens stay in process memory. Only a 200 JSON report
with the expected schema and snapshot digest is saved, up to 16 MiB.
A SAML enterprise provider would require a separately approved broker
implementing this precise OIDC profile. Native SAML, enterprise IdP
compatibility, unattended refresh and browser dashboard sessions are
outside this flow. Test against disposable tenant identities first.

## Managed client federation

A managed HTTPS client can require an additional certificate-bound OAuth
access token on **every** request, including monitoring requests. The
listener stays on loopback with mutual TLS. Existing SPKI, URI SAN, local
revocation, role, tenant and request checks still apply. An optional
[interactive PKCE sign-in](identity-review.md#browser-sign-in) lets enrolled
users start a short, certificate-bound session with a compatible broker.

Configure a top-level `federation` object with one exact HTTPS `issuer`,
`audience`, `client_id` and `ed25519_keys` mapping key IDs to unpadded
base64url 32-byte public keys. Obtain them over a separately authenticated
administrative channel. Never store an issuer private key or bearer token
in the console configuration. The service does no discovery or key fetches.
Configure a member's exact `federated_subject` to require a token. A subject
may map to just one member across all tenants. Set `require_federation`
to true on a tenant to reject configurations containing any unbound
member. Unbound certificate-only clients must omit Authorization.

The accepted access token profile is deliberately narrow.

- One Authorization Bearer header of at most 4096 bytes. Compact JWS
  with exactly alg EdDSA, typ at+jwt and a provisioned kid.
- Exact string iss, aud, client_id and sub. A nonempty jti, scope krino,
  integer iat and exp with at most 300 seconds lifetime, optional nbf.
  Synchronize clocks. There is no expiration grace period.
- cnf contains x5t#S256, the unpadded base64url SHA-256 of the client
  certificate DER. Use the actual presented certificate during rotation.
  Tokens are reusable with that certificate during their validity.
- Extra claims and JOSE parameters are rejected. Roles always come from
  private local configuration. Supply access tokens only within the
  requesting process. Keep them out of files, URLs, command lines and logs.

For an issuer rotation, add the new public key under a distinct ID,
run configuration preflight, restart, validate both key IDs,
then retire the old ID and restart after its last token has expired.
For compromise, retire the key immediately. Up to eight keys are allowed.
Provisioning, issuer compatibility, key custody, OIDC browser login,
SAML and smart card acceptance need separate enterprise testing.

## Policy-constrained certificate enrollment

For a managed client certificate, an administrator can set
`certificate_policy_oid` on the member to one approved canonical dotted
policy identifier. Confirm the exact policy with the issuing PKI and
record the verified certificate-to-person mapping before enrolling the
public key. Never infer a role from an issuer, display name or card number.

This profile requires the existing direct-issuer client CRL configuration.
It checks the specific policy on the leaf at every request, digital
signature use, explicit client authentication EKU, the enrolled SPKI,
lifetime and revocation. CA certificates, anyPolicy configuration and
unrestricted EKU are rejected. Reissue and overlap keys only after checking
the new certificate against the same policy. Refresh the signed CRL and
restart with its independently pinned digest before expiry.

A managed browser can delegate TLS signing to approved CAC/PIV middleware.
The console never requests a PIN or imports a card private key. Policy
membership alone cannot establish hardware key custody. Real readers,
issuer chains, smart card selection, PIN enforcement, removal and revocation
must be tested by the PKI owner. Multi-tier CRLs and interactive OIDC
or SAML browser login remain outside this profile.

## Offline client certificate revocation

Optional top-level `client_crl` contains an absolute private file `path`
and the administrator-approved lowercase `sha256` of the exact DER CRL.
Obtain the digest separately and protect the configuration against rollback.
This profile requires a single direct client CA in client_ca with CRL
signing usage and a subject key identifier. Supply a full signed CRL of
at most 1 MiB with issuer, authority key ID, number, thisUpdate and
nextUpdate. Delta, indirect, partitioned and unsupported extensions are
rejected. A client chain must contain just the leaf and that trusted CA.
Local certificate fingerprint revocations continue to apply.

Before nextUpdate, independently verify a newer list and number, stage
it privately under a new name, update the pinned digest, preflight and
restart. No online CRL or OCSP service is contacted. The in-memory list
is checked on each request. Expiry denies access including on open
connections. A stale or invalid configured list blocks startup and offline
state commands until replaced. Preserve the current trust material in
disaster recovery procedures. Test issuance, overlap, revocation and
recovery against a dedicated lab CA before enabling this setting.

### Isolated candidate orders and rollback evidence

Use the database console login on a protected administration host. Testing
approval applies only to an isolated candidate. The administrator must
review the immutable candidate and change independently before dispatch.
Keep the console config, assessor coverage policy, runner public key and
assessor public key under separate administrative control. Use distinct
Ed25519 keys with canonical public PEM. Neither signer may be an enrolled
console key. Use absolute, private regular files.

After request and approval, export and independently retain the current
review checkpoint. Set the tenant checkpoint in a private copy of the
console config to that **exact** checkpoint. Recheck after any ledger
change. The test order expires 24 hours after approval. The index is
zero-based. The following Bash commands require approved values for the
database file, job UUID, config, index and candidate manifest digest.

```bash
set -eu
umask 077
args=(--config "$DB" --job "$JOB" --console-config "$CONSOLE" --index "$INDEX" --candidate "$CANDIDATE")
krino-platform test-order "${args[@]}" > order.json
```

Deliver those exact bytes through an authenticated channel to the approved
isolated runner. Check the order digest against the administrator's copy.
The runner must enforce its own authorization, single use and expiry.
The order contains identifiers, never commands. Retain the original baseline
by digest. Test the candidate, collect the independent snapshot during the
test and restore the baseline in the lab. A failed restore requires operator
intervention. Never use this approval to change a deployed workload.

The runner signs the exact UTF-8 JSON bytes of a `krino.test-receipt/v1`
object with these required fields.

| Field | Value |
|---|---|
| schema | krino.test-receipt/v1 |
| order_sha256, snapshot_sha256 | Lowercase SHA-256 hex including any trailing newline |
| started_at, finished_at | UTC RFC 3339 instants bracketing the snapshot |
| tests_passed | Boolean |
| restored_manifest | Original baseline sha256 manifest identifier |
| test_log_sha256, rollback_log_sha256 | Hashes of different retained logs, each at most 4 MiB |

Use the independent assessor's detached signature and approved
`krino.coverage/v1` policy for the candidate. Require one container in
the same application, four complete runs with distinct original report
hashes, no gaps and no reported findings. Store the resulting evidence
only if verification succeeds, in a new private directory.

```bash
krino-platform verify-test "${args[@]}" --runner-key "$TRUST/runner.pem" \
  --receipt "$LAB/receipt.json" --receipt-signature "$LAB/receipt.sig" \
  --test-log "$LAB/test.log" --rollback-log "$LAB/rollback.log" \
  --key "$TRUST/assessor.pem" --policy "$TRUST/coverage.json" \
  --input "$LAB/snapshot.json" --signature "$LAB/snapshot.sig" > evidence.json
sha256sum evidence.json
```

A reviewer must inspect the original reports, test semantics, log contents
and restoration separately. The output authenticates claims and file hashes.
It cannot establish their truth or prove production deployment. Retain all
inputs and the checkpoint with the evidence. The owner can submit its digest
for human review. The command never updates closure, executes supplied code
or deploys or rolls back a production workload.

### Enterprise SAML through a trusted identity broker

An administrator can require upstream SAML 2.0 sign-in on the existing
mutual TLS device and API profile. Configure the same optional
`federation.saml_broker` on the resource server and workstation. Require
federation for the tenant and pin a different subject to each member.

```json
{"idp_entity_id":"urn:example:idp","sp_entity_id":"urn:example:broker","authn_context":"urn:oasis:names:tc:SAML:2.0:ac:classes:SmartcardPKI"}
```

The broker is the service provider. Pin trusted metadata and signing keys
there. Require SP-initiated responses, signed assertions, exact issuer,
recipient, audience, request correlation, time limits and replay rejection.
Disable fallback to local accounts and any user-editable claim mappings.
The broker must put the three fields above plus integer Unix seconds
`auth_time`, `valid_until` and lowercase hex `assertion_sha256` (digest of
the validated signed assertion) in a signed `saml` object in both tokens.
Use the earliest upstream expiry. Issue tokens that expire by that time.
Reauthenticate within five minutes. No raw XML or assertion belongs on
the workstation, in Krino, or in logs. The console checks the context on
every request. The workstation also rejects spliced sessions. The broker
cannot assign a local role. This requires an approved compatible mapper,
an externally tested broker and independent hardware and revocation checks.
Krino does not terminate SAML itself.

### Authenticated request limits

Each enrolled actor in a console process shares one allowance across old and
new keys. Up to two simultaneous requests may use the four global slots.
The initial budget is 60 requests, replenished at five per second. Non-GET
requests also spend a separate allowance of 12 replenished at one per second.
These defaults bound work after authentication. They do not limit handshakes
or coordinate multiple replicas. On HTTP 429 wait at least the Retry-After
interval. Read current history before deciding whether to retry a change.
Monitor krino_console_rate_limited_total using the tenant monitor credential.

Decision requests must be unencoded JSON without trailers. The console
rechecks time, certificate chain validity, retirement, revocation and any
certificate-bound token after blocking operations and before dispatching a
write. A cancelled database call can have an uncertain outcome. Verify the
committed history and revision before retrying.

For temporary risk decisions, see [inherited exception limits and renewed assessments](fleet-export.md#manage-exceptions-and-renewed-evidence) and [single-request delegation](identity-review.md#delegate-one-pending-exception).
