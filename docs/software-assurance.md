# Local software inventory and assurance

This evaluation profile covers approved local Python wheels and npm
`package-lock.json` files on Linux amd64. It does not install the artifact
or inspect a live workload. A file SHA-256 identifies file bytes. Never
substitute it for an OCI platform manifest. Existing image verification
with a publisher identity and issuer or a trusted key remains separate.

## Collect and retain

Use Go as pinned in go.mod, an unprivileged account and a private working
directory. Provision [the approved external tool versions](third-party-integration-policy.md#local-inventory-and-offline-signature-tools)
under a trusted path. Do not mount runtime sockets or credentials. Deny egress
and enforce process, CPU and memory limits in the evaluation environment.
The CLI disables update checks, strips the child environment and sets
deadlines. It does not create an OS sandbox. Supply no confidential files.

```sh
umask 077
go build -o ./bin/krino ./cmd/krino
./bin/krino sbom generate --application "TLS lab" --syft /opt/tools/syft \
  --artifact /private/lab/certifi-2024.6.2-py3-none-any.whl \
  --output before.results > before.json
./bin/krino import-results --input before.results --output before.snapshot
./bin/krino report --snapshot before.snapshot --format dashboard > before.html
```

The create-only results file contains the original Syft JSON, CycloneDX 1.7
and SPDX 2.3 JSON bytes in base64. One inventory supplies all three formats.
The JSON summary contains known gaps, PURLs, licenses, hashes and dependency
IDs where available. Unknown components can leave gaps. Ambiguous identities,
conflicting package sets and invalid references fail closed. Keep the original
files privately for replay. Standalone import also accepts one of
`--syft`, `--cyclonedx` or `--spdx` with `--application`, an RFC3339
`--captured` and `--manifest sha256:FILE_HASH` for these file profiles.
Limits include 8 MiB input, 2,000 wheel members, 16 MiB expanded wheel,
1 MiB per child stream, and 4 MiB encoded envelope. Empty inventories
never count as security coverage.

Run `./quickstart.sh`. In **Settings → My assessments → Import evidence**,
choose **Multi-engine results** and upload the results file. **History →
Search software inventory** searches stored file assessments by application,
digest, package, version and license. Open a match and expand **Imported
evidence** on Overview. Repeat for another version under the same application.
The existing local database retains the input and review history until
reset or uninstall. Imports cannot vouch for signatures or deployment state.
Use the following separate verifier.

## Verify without a registry

Obtain the public key and expected lowercase SHA-256 of its DER
SubjectPublicKeyInfo from an independent trust administrator. Never derive
the trusted value from a supplied evidence package alone. The offline
profile accepts only private Cosign v0.3 bundles with an ECDSA P-256 public
key hint. It checks the signed blob digest and the DSSE signature,
in-toto v0.1 subject, predicate type and complete CycloneDX JSON content.
Object order may differ. Values, including large integers, must agree.

```sh
./bin/krino sbom verify --key /trust/publisher.pub --key-sha256 "$PUBLISHER_PIN" \
  --artifact "$WHEEL" --signature before.sig --input before.results \
  --attestation before.att > before.proof.json
```

Omitting both attestation flags verifies only the blob. This proof covers
neither the other formats nor the application label. Keep the verification
receipt and original signed objects. The offline policy has no transparency
log, trusted signing time, revocation service or keyless identity proof.
Use independent trust distribution and rotation. Do not relax public
registry verification to accept a private bundle. Workers receive no signing
credentials. Release signatures require separate authorization and custody.

## Review a change in intelligence

Use an independently reviewed update to a saved inventory. A reviewer
copies the original krino.results/v1 file with one asset and all three
unchanged documents. Set the asset's `inventory_at` to the original
`captured_at` and the top-level `captured_at` to the new UTC review time.
Populate one asset run with `engine` krino, `status` partial, a reviewed
`version`, `lineage`, and `feed` equal to the lowercase 64-hex SHA-256
of the reviewed intelligence. Its native `report` contains `asset` equal
to the file identity and `observations` using the original Syft component
IDs and exact installed versions. Include advisory, severity and supported
proposal where evidenced. Sign the entire update as a blob outside the
worker, using a separate reviewer identity. Supply the actual latest
retained version and keep the detached bundle with the new version.

```sh
./bin/krino sbom reassess --previous before.results --input update.json \
  --signature update.sig --key /trust/reviewer.pub --key-sha256 "$REVIEWER_PIN" \
  --output reviewed.results > delta.json
```

The command rejects cross-application changes, changed original documents,
future or non-increasing times, unchanged feed identity and reviews at least
24 hours old. It reuses comparison, priority and campaign calculations.
Read `assessment.comparison` for additions and absences, and import the
new file into My assessments. No absence authorizes closure. Review time
does not refresh package capture time. This operator-triggered path trusts
the reviewer for the intelligence and advisory applicability. It does not
fetch a feed, prevent selection of an older baseline, sign a decision,
or perform background matching or automatic campaign transitions.

## Follow an independently approved review in PostgreSQL

Use this profile when the reviewer supplies decisions about known components
of an authorized, stored file inventory. A manager process watches one inbox
for one baseline. The database assigns the tenant from the login. Each new
approval names the exact previous input and a new intelligence digest.
The existing worker recalculates priorities and proposed campaigns. This
does not discover vulnerabilities, contact vendors, execute fixes, close
cases or grant release authority. No change to the basic Podman startup is
required.

1. Follow [platform storage](platform-storage.md) for PostgreSQL 15 or newer.
   Back up and test restore before migration. Stop old clients, migrate as the
   dedicated owner to schema 10 and upgrade clients together. Roll back using
   the prior binaries and verified pre-upgrade backup. Use distinct manager,
   reader and worker logins. Start a worker with at least 250 mCPU and 128 MiB.
2. Use absolute paths to 0600 files in private directories. Generate a
   three-format results file with the previous instructions. Use a private
   manager and reader connection file and the digest of the approved processing
   configuration. Keep reviewer credentials off all Krino workers.

```sh
umask 077
go build -o bin/krino-platform ./cmd/krino-platform
bin/krino-platform submit --config "$MANAGER" --format results \
  --input "$PWD/before.results" --revision "$CONFIG_SHA256"
# Set JOB to the new UUID. Wait for the worker to finish with partial coverage.
bin/krino-platform software-context --config "$READER" --job "$JOB" > context.json
```

3. Supply the context to the independent reviewer through a private channel.
   The reviewer checks the application, immutable file identity, inventory,
   approved intelligence source and actual applicability. Use only the
   `review_template` object as the decision body. Preserve schema, tenant,
   baseline, previous job UUID, previous input SHA-256, application and
   artifact. Set UTC RFC3339 `issued_at` and `expires_at` at most 24 hours
   apart, `source` and the lowercase SHA-256 of the approved evidence in
   `feed_sha256`. Include a full array of `observations` with exact component
   IDs, installed versions and either affected, unknown or under_investigation
   disposition. Each component and advisory pair must be unique. Use a
   proposal only with supporting evidence. For an explicitly documented
   vendor fix, supply `context.advisory_evidence` with `evidence_ref`,
   `observed_at` and `fix_path` of vendor_patch or vendor_backport.
   Optional `lifecycle` entries contain `component`, `support_ends` (YYYY-MM-DD)
   and `reference`. Omission leaves lifecycle unknown. The reviewer is
   responsible for feed authenticity, timeliness and support claims.
4. On the independent signing service, produce a private Cosign v0.3 P-256
   blob bundle over the exact JSON bytes. Publish the signed decision and
   bundle as separate files in the protected inbox by atomic replacement.
   A transient mismatched pair is rejected and retried. Provision the
   trusted reviewer public key and its DER SHA-256 through a separate
   administrator-controlled channel. Use a separate key per tenant and
   restart the watcher after a trust change.

```sh
bin/krino-platform software-watch --config "$MANAGER" --job "$JOB" \
  --key "$REVIEWER_PUB" --key-sha256 "$REVIEWER_PIN" \
  --input "$INBOX/decision.json" --signature "$INBOX/decision.sig" \
  --interval 60 >> private-events.jsonl
```

The default is a single check. Poll intervals are 30–86400 seconds.
Protect stdout as sensitive data. Watch events contain changes in
observations, priorities and proposed fixes. A queue event is provisional.
An identical decision and signature do not enqueue another job. Read the
verified latest record for durable notices if event delivery was interrupted.
After the worker finishes, use the same original JOB for both the new
context and current status.

```sh
bin/krino-platform software-status --config "$READER" --job "$JOB" \
  --key "$REVIEWER_PUB" --key-sha256 "$REVIEWER_PIN" > review.json
bin/krino-platform software-status --config "$READER" --job "$JOB" \
  --key "$REVIEWER_PUB" --key-sha256 "$REVIEWER_PIN" --dashboard > review.html
```

Open Overview and expand **Signed inventory review**. The offline page
records verification at export time. Rerun status to verify current evidence.
Pending, cancelled, failed, superseded or expired updates cannot fall back
to a prior success. Failed jobs require a fresh review against the new
context and a new feed revision after bounded retries. A held campaign
cannot inherit an earlier approval. An absent finding remains inconclusive.
An operator with database restore privileges must check the independent
audit checkpoint to exclude rollback of the entire database.

### Reproduce the private acceptance test

On an unprivileged Linux amd64 test host with the PostgreSQL tools on PATH,
the two approved certifi wheels and successful raw lab observations, run

```sh
SYFT_BIN=/opt/tools/syft COSIGN_BIN=/opt/tools/cosign \
  WHEEL_DIR=/private/lab/wheels LAB_RECEIPT=/private/lab/pass.json \
  KRINO_SOFTWARE_EVIDENCE_DIR=/private/lab/new-evidence \
  scripts/test_platform.sh local software
```

The optional evidence destination must be new. The test uses a disposable
review key, an isolated PostgreSQL cluster and the real local file provider.
It delivers a signed decision after the first poll, checks a repeat,
restores the database and compares the authenticated results. It performs
no new package installation or live rescanning. Use approved, sanitized
inputs only. Never run this private mode with customer data in public CI.

## Compare with a disposable trial

Generate and verify the second wheel as above. Run the existing authorized
certifi rehearsal separately. Use its raw observations for the comparison.

```sh
./bin/krino sbom compare --before before.results --after after.results \
  --observations /private/lab/observations.json > assurance.json
```

The optional Linux replay checks exact package identities and baseline,
candidate and recovery hashes. A failed mandatory probe writes the result
and exits unsuccessfully. The replay remains unverified. It cannot certify
the execution environment, establish a complete CVE delta or approve a
change. The comparison alone does not verify a signature.

For the offline integration test, provide the two unmodified public wheels
pinned by deploy/automation/lab/exercise.py and absolute paths to tools.
Use a disposable isolated lab with Python 3, Bash, coreutils and OpenSSL.
The two optional arguments are successful and intentionally failed raw lab
observations in that order. Omitting both skips the trial checks.

```sh
KRINO_BIN="$PWD/bin/krino" SYFT_BIN=/opt/tools/syft COSIGN_BIN=/opt/tools/cosign \
  WHEEL_DIR=/private/lab/wheels scripts/test_supply_chain.sh \
  /private/lab/pass.json /private/lab/health-failure.json
```

The script uses temporary test-only publisher and reviewer keys and
private signing configuration. These test signatures convey no release
approval. There is no registry publication or production deployment.

## Regression feed review

The scheduled workflow checks both expiry clocks every three hours from
main. Within 12 hours of expiry it renews only the due sources. Trivy
requires origin and mirror agreement plus embedded metadata. Grype requires
the active Anchore listing with the reviewed schema. Both archives must
pass byte limits, checksums and freshness before a proposal. A retained
archive cannot gain time. Manual `feed_lock.py propose` checks both upstreams. An insufficiently fresh or invalid replacement
fails the check. Only allowlisted public metadata can pass to a separate
draft job. The existing private database regression stays private.

By default maintainers review the summary. To opt in to draft PRs, a
repository administrator must permit GitHub Actions to create pull requests,
allow the job's contents and PR write permissions and set repository variable
`KRINO_FEED_REVIEW_PRS=true`. The bot never merges. GitHub can suppress
workflows on token-created events. Have a maintainer trigger required checks
on the proposed revision, run the private offline regression with approved
databases and verify current dates before promotion. Review failures and
missed schedules manually. No expiry override is available.

## Monitor a fleet

Use the PostgreSQL profile for multiple authorized file inventories. Each
target is an immutable original three-format inventory job. A separate
reviewer supplies a full signed decision for each affected baseline using
[the existing review process](#follow-an-independently-approved-review-in-postgresql).
The workload name is an operator label. The reviewer binds the application,
file digest, prior job and prior bytes. Nothing here establishes that this
file is running on that host. This workflow consumes approved intelligence.
It does not monitor upstream feeds or run live scanners.

### Prepare the watcher

1. Stop old clients, verify a backup and rehearse restore. Apply schema 10
   with the dedicated database owner and deploy matching clients together.
   Keep the evaluation quickstart separate. Use PostgreSQL 15 or later.
2. Run at least one existing worker per tenant with 250 mCPU and 128 MiB
   or more. Use separate manager, worker, reader and console logins.
   Provision a distinct trusted reviewer key and pin per tenant through an
   independent channel. Never give a worker the signing key.
3. Create a tenant-specific directory with mode 0700. Protect the plan,
   login files, public key, signed decisions and output with mode 0600.
   Set all path variables below to absolute paths. Use a separate inbox
   per tenant. Only the trusted reviewer should publish there.
4. Save a plan like this as `$PLAN`, substituting real original job UUIDs,
   application names, owners and service-level targets in hours.

```json
{
  "tenant": "blue",
  "sla_hours": {"Urgent": 4, "High": 48, "Review": 168, "Routine": 720},
  "owners": {"Billing": "finance-apps", "Checkout": "commerce"},
  "targets": [
    {"baseline": "30cf9d19-88e4-4fa3-a9c3-16424a2870d8", "workload": "invoice-api", "application": "Billing"},
    {"baseline": "565ddea4-cb4b-4a0a-ad16-b2bb1497d122", "workload": "order-api", "application": "Checkout"}
  ]
}
```

Publish each decision as `$INBOX/<baseline>.json` with its Cosign bundle at
`$INBOX/<baseline>.sig` using atomic replacement. Keep both files in place
until the next update. Use one watcher per plan. Restart after a policy,
membership or key change. Keep each baseline paired with its original
workload label. Follow a new deployment under a new baseline.

```sh
umask 077
bin/krino-platform software-fleet --config "$MANAGER" --plan "$PLAN" \
  --inbox "$INBOX" --key "$REVIEWER_PUB" --key-sha256 "$REVIEWER_PIN" \
  --interval 60 >> private-cycles.jsonl
```

The process waits 30–86400 seconds between completed cycles. Omit
`--interval` to run one pass. First intake queues jobs. A subsequent pass
after worker completion persists the new campaign summaries and alerts.
The existing per-tenant queue caps active work at 256. Run consumers
concurrently. Rejected entries, transiently mismatched files and busy
queues are retried on later polls. A single pass returns failure on an
unavailable item and still reports successful intakes. Check manager logs
and cycle output. Resolve failed jobs with a fresh signed revision. Stop
with SIGTERM. Repeated delivery cannot duplicate an accepted review.

### Review work and notifications

```sh
umask 077
bin/krino-platform software-fleet-report --config "$READER" --plan "$PLAN" \
  --key "$REVIEWER_PUB" --key-sha256 "$REVIEWER_PIN" --dashboard > fleet.html
bin/krino-platform software-notices --config "$READER" --after 0 > batches.json
```

Open the private HTML file offline. Omit `--dashboard` for JSON. Refresh
the export to revalidate each review. Individual entries reflect their read
times during the cycle. Expand coverage and each action to find review job
IDs. Use the original console for assignments, exceptions and decisions.
The fleet view is read-only. It shows operational progress from the ledger,
including human closure. All imported reviews remain partial. Outstanding
counts include historical actions when evidence expires or disappears.
There is no inferred fix, inherited approval or privileged action.

SLA hours must be nondecreasing from Urgent to Routine, from 1 to 8760.
Reviewed items use Review hours. The first tracked signed observation starts
the clock. A tighter policy, higher priority or earlier console due date
can shorten it. A repeated review, lower priority or exception cannot extend
it. Console assignments override the application owner on that job.
Calendar dates include the full UTC day. Only a granted exception can
generate an expiration alert. Expiry and overdue checks run during polling.

The notification inbox persists in PostgreSQL. It reports new observations,
priority changes, proposed changes, explicitly reported vendor patches or
backports, expired exceptions and missed deadlines. Vendor support remains
a reviewer statement. Poll until the result is empty, passing the last
successfully consumed batch sequence to `--after`. Store each tenant cursor
separately. Deduplicate by tenant and sequence after a consumer restart.
Each page holds at most 32 batches and 4 MiB of alert payloads. There is
no external messaging service. Keep the append-only operational history
under the same access and backup controls as other security records.
Manager and reader logins can see task progress, never raw decision reasons
or credential fingerprints through this projection.

A private plan fits 1 MiB and up to 4,096 unique baselines. Limit each
report to 20,000 tracked observations and each baseline to 4,096 tasks,
4 MiB of summary and 2 MiB of notices per change. Split large plans before
running. Exceeding limits can leave a partial cycle. Check the durable
notification cursor before retrying.

### Reproduce the fleet drill

Run `scripts/test_platform.sh local fleet` as an unprivileged Linux user
with the normal PostgreSQL test prerequisites. Optionally set
`KRINO_FLEET_HTML` to a new absolute private file. The drill creates
1,000 controlled file identities, signs scoped fixture reviews using
ephemeral keys, processes two tenants with two worker processes, checks
idempotency, console progress and restored notification history. The timer
starts after seeding. It includes intake, worker normalization and durable
notification reconciliation. CPU and sampled summed resident memory cover
the manager and worker children. PostgreSQL activity and storage growth
are measured separately. These local socket measurements characterize
review processing only. They convey no vulnerability detection accuracy.

### Advance reminders and a private notification relay

Optionally add `"reminder_hours":24` to the fleet plan. Choose 1–168 hours, or zero to disable advance alerts. Poll more often than that interval. A poll entering the reminder window creates `deadline_approaching` or `exception_expiring`. The stored projection prevents duplicate reminders for an unchanged job, owner and date. Renewed evidence and reassignment can generate fresh notices. Active exceptions do not extend the SLA clock. Expired and missed notices continue independently.

To hand off counts to an operator-managed service, configure a separate private subscription file for each tenant and audience. This is optional and requires a manager login. Existing reader inbox access is unchanged.

```json
{
  "schema":"krino.fleet-relay/v1",
  "tenant":"evaluation",
  "socket":"/run/krino-private/alerts.sock",
  "ed25519":"<unpadded base64url of the relay's 32-byte public key>",
  "priorities":["Urgent","High"],
  "owners":["billing-oncall"]
}
```

Use an administrator-controlled path, private socket directory (0700) and subscription file (0600). Omit the owners list for all owners. The relay must authenticate local peers, keep its signing key private and deduplicate messages before acknowledging. Never give the relay database credentials.

```sh
bin/krino-platform software-notices --config "$MANAGER" \
  --relay-policy "$SUBSCRIPTION" --after 0
```

For each matching batch the service receives one newline-terminated JSON packet per Unix connection. Its `schema` is `krino.fleet-counts/v1`. The `id` is the stable SHA-256 of the subscription and batch. `urgent`, `high` and `other` count selected alerts. `deadlines` and `exceptions` count overlapping categories. No application names, owner names, findings, reasons or job IDs are sent. After durable acceptance, write the raw 64-byte Ed25519 signature of the exact packet including its newline. No internet service or fallback destination is contacted.

The command returns `after`, `accepted_batches`, `filtered_batches` and `attempts`. Advance the private per-subscription cursor only on success. Poll again until no batches remain. A missing or incorrect acknowledgement triggers up to three attempts with a two-second timeout per connection and a 30-second page budget. On failure reuse the previous cursor. Replays for unchanged policy and records reuse the same ID. Keep a separate cursor when changing filters or relay policy. A signed receipt proves relay acknowledgement only. The operator remains responsible for delivery to people, escalation and monitoring.

### Link operational notices across fleet reviews

Add `--notice-after 0` to `software-fleet-report` with the same reader
configuration, plan and reviewer key. Use `--dashboard` and expand
**Notice history** on a matching action, or inspect `notice_page.links`
in JSON. Each zero-based `inventory_index` and `task_index` addresses
`inventories[i].tasks[j]` in that response only. The link carries the
prior review ID, notification kind, UTC timestamp and batch sequence.

Use `--notice-pages 1` (default) through `--notice-pages 4` with a cursor. The report checks one more page for `more_available` in detailed exports. Any read failure or repeated sequence aborts the export. A short page can mean the byte budget was reached. The report reads this bounded window through the same tenant login
before collecting the current inventories. Each link requires the baseline,
workload, application, asset, kind, advisory, component and installed version
to match. A former reviewer, action or reference is never carried into the
history. The underlying report still contains private task details.
Ambiguous matches fail the export. The history and inventory reads do not
share an atomic snapshot.

Use the returned `through` value as the next cursor, even if no links matched.
When it equals `after`, no further page was available at read time. A missing
link cannot establish an absence of earlier findings, deployment, closure or
absence of a notice on another page.
