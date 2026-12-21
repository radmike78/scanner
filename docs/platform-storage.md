# PostgreSQL assessment service

The optional `cmd/krino-platform` process runs bounded jobs over **saved**
`krino.results/v1` and `krino.snapshot/v1` files. Each worker normalizes
evidence, computes portfolio risk, records workload identity and counts,
and preserves gap status. No command in this process launches a scanner.
Use the standalone CLI unchanged when a database is unavailable.

Schema 7 adds [registry captures, profile assignments and scheduled report imports](registry-profiles.md). Only the trusted registry reader needs outbound registry access.

## Public revision history

Schema 11 introduces a read-only projection of the newest twelve accepted research revisions for the current tenant. Managers and readers can inspect revision and signer fingerprints, retrieval, acceptance and expiry times and KEV and EPSS publisher dates. Raw signals, tenant names and login IDs remain private. Existing revision and anti-rollback records are unchanged. Back up schema 10 before the owner migrates it, using the same stop, migrate and restore process below. The projection grants no activation or rollback authority.

## Approved scan queue migration

Schema 10 adds the tenant-scoped scan queue and a trigger for partial results from queued requests. Stop old clients, take a verified backup and run `bin/krino-platform migrate --config "$OWNER"` before restarting the processor and workers. The processor requires the current schema. Rehearse rollback by restoring the original backup and matching binaries in isolation. Reconcile outstanding requests before resuming, including after a restore. Do not run a restored queue alongside its original.

Queue access requires the existing tenant manager. Local analyst requests are further scoped by the key fingerprint. Rotating the analyst key removes access to the prior key’s queue controls. Authorized saved reports remain in History. Queued and running requests reserve slots in the 48-assessment evaluation budget. The request table holds at most 256 rows. New admissions discard unsuccessful terminal requests older than one day. Submission history and audit events remain separate. A delayed request does not reserve capacity on the scanner worker.

### Scanner capacity

Schema 14 replaces the single-worker claim with tenant-scoped reservations. Use the migration procedure above. The default still permits one selection at a time. The standard evaluation installation starts one processor and one image worker. For parallel operation, provision separate processor and image worker pairs with private sockets and separate temporary storage. All processors in a tenant use the same database queue. Each pair needs its own approved media and resource limits. A queued request can only start under its exact policy digest. A missing or mismatched catalog leaves it queued until a matching processor claims it, cancellation or timeout.

Use the tenant manager connection for both commands. Read the current limits and reservations before making changes.

```sh
bin/krino-platform scan-capacity --config "$MANAGER"
```

Drain running selections. Copy the returned `limits` object into a private file, keeping the tenant and revision exactly as read. For example, a first edit for the local tenant might allow two image workers and five simultaneous tasks. Only Trivy could run on both workers at once.

```json
{"tenant":"local","revision":0,"workers":2,"slots":5,"krino":1,"trivy":2,"grype":1,"clair":1}
```

```sh
bin/krino-platform scan-limits --config "$MANAGER" --input /private/scan-limits.json
bin/krino-platform scan-capacity --config "$MANAGER"
```

The database accepts 1–8 workers, 4 to four times the worker count in slots and 1 to the worker count for each engine. It rejects stale revisions, another tenant, updates during active leases and non-manager access. A successful change increments the revision and records the limits in the audit log. After a restore, reconcile these limits against independent records before starting any processor. Return to single-worker operation by applying the current revision with one worker, four slots and one of each engine.

One selection reserves one worker. Sequential mode reserves one task slot. Concurrent and adaptive modes reserve one slot per selected engine. Every selected engine counts against its own limit for the entire lease, including inventory and handoff. The image worker budgets 500 CPU millicores, 768 MiB memory and 128 MiB scratch per scanner task. Allow separately for acquisition, inventory, process overhead and cleanup. These counts describe database reservations. They do not measure actual consumption or replace host resource controls. Cancellation or lease loss may precede process termination.

The oldest ready request fitting the policy and all limits wins. A waiting request spends no attempt and keeps its entire engine selection. Smaller requests can pass a larger one until capacity becomes available. The next poll reclaims expired leases, including when the catalog is unavailable. A stale token cannot publish. Check `reserved` alongside worker health and the analyst’s queue before retrying. Changing capacity never grants image, feed, catalog or registry access.

## Research migration

Version 9 adds tenant-scoped, forced-RLS public research history and source revision floors. Follow the stop, backup, owner migration and restore procedure below, including for schema 8 installations. Each accepted bundle records actor, signer, retrieval and expiry, bundle digest and source stamps. The bounds are 1 MiB of stamps per release and 100,000 source keys per tenant. Monitor growth and reject over-budget revisions. Keep the original signed archive separately. The reader cannot promote a revision. A tenant lock serializes acceptance with writes from the research fleet. Older retrieval times, regressed source dates and conflicting equal-date checksums fail closed. Publisher comparisons normalize object key order, string escaping and whitespace while preserving array order and number tokens. NVD comparisons exclude changing response timestamps by using the CVE object. The signed archive still includes the exact response.

A database restore can rewind this ledger. Reconcile its latest digest against independent operator records before enabling reads or scheduling. Removing a pin disables ingestion on that mount. Coordinate revocation across replicas and replace compromised keys before resuming. Permanent distributed revocation and independent recovery remain open.

## Registry review migration

Schema 8 adds a bounded, forced-RLS association table, a foreign key to inventory, catalog retirement and profile admission checks. Existing jobs and historical migrations are unchanged. The migration grants the new review functions to existing managers. Newly enrolled roles pass the same runtime role checks. An analyst in the local evaluation uses the existing tenant manager service. A reader, reviewer or worker cannot create or list mappings.

Stop timers and workers, take and verify a complete protected backup with the original binaries, then run `bin/krino-platform migrate --config "$OWNER"` before restarting clients together. Verify the readiness check and restore one report and its link before resuming timers. A backup from schema 7 must first be verified by the matching software. For rollback stop writes and restore that backup in isolation with the matching release. Reconcile later decisions before any cutover. Never edit past checksums or drop the link table in place.

A completed job is a tenant-owned saved assessment with its own access rules. A version 1 link is a subsequent analyst decision. The existing registry poll and association writer serialize on the same tenant lock. A link copies one descriptor with its original sequence and pins the profile, source and snapshot hashes. At most 4,096 links per tenant including retired links are accepted. Pruning old catalog rows does not break this record. There is no automatic deletion of decisions. Budget for protected retention before reaching the limit.

Use READ COMMITTED. A new failed or scope-reduced capture retires links to removed repositories. A moved tag leaves its old mapping historical while that repository remains permitted. A due capture blocks access until the next successful sync. A manager retiring a connection must stop its timer and allow its current authorization interval to expire or sync a reduced scope. Changes outside the platform take effect at the next recorded poll or expiry. Already delivered bytes cannot be recalled. Current access is checked per request, including linked downloads. The mapping adds no rights to read or modify a tenant report. Independent tenant report access and review remain available through their original routes.

## Provisioning

Use PostgreSQL 15 or newer in a dedicated database. Require encryption at
rest, encrypted backups and a private network. Restrict pg_hba.conf to
approved addresses and SCRAM over verified TLS. Use individually provisioned
LOGIN roles without memberships, CREATEROLE, CREATEDB, REPLICATION,
SUPERUSER or BYPASSRLS. Assign the database to a separate migration login.
Revoke PUBLIC schema creation and database access and grant CONNECT only
to designated logins. Give application logins no direct table privileges.
Never use connection multiplexing that substitutes a shared database login.
The tenant boundary depends on session_user.

Build `CGO_ENABLED=0 go build -trimpath -o bin/krino-platform ./cmd/krino-platform`.
Create a private connection file for each login. Use absolute administrator
controlled paths and owner-only regular files for configuration, inputs and
passwords. The server name must match its certificate. Ambient PostgreSQL
settings and unverified TCP are not supported.

```json
{"host":"db.internal.example","port":5432,"database":"platform","user":"billing_mgr","ca":"/run/db/ca.pem","password_file":"/run/db/password"}
```

For local disconnected operation, set host to the absolute path of a private
0700 socket directory, omit ca and password_file and require peer
authentication. Use a separate OS principal for each operational identity.
The test harness uses a disposable cluster and peer mapping only for the
user running the tests.

```sh
umask 077
bin/krino-platform migrate --config "$OWNER"
bin/krino-platform enroll --config "$OWNER" --login billing_mgr --tenant billing --role manager
bin/krino-platform enroll --config "$OWNER" --login billing_worker --tenant billing --role worker
bin/krino-platform enroll --config "$OWNER" --login billing_reader --tenant billing --role reader
bin/krino-platform ready --config "$MANAGER"
bin/krino-platform submit --config "$MANAGER" --input "$PRIVATE_RESULTS" --format results \
  --revision "$FEED_CONFIG_SHA256" --timeout 900 --attempts 3 --cpu 250 --memory 128
bin/krino-platform worker --config "$WORKER" --cpu 500 --memory 256 --once
bin/krino-platform history --config "$READER"
bin/krino-platform inventory --config "$READER" --job "$JOB"
bin/krino-platform report --config "$READER" --job "$JOB" --format dashboard > dashboard.html
bin/krino-platform snapshot --config "$READER" --job "$JOB" > snapshot.json
bin/krino-platform audit --config "$MANAGER" --after 0
```

Use a new private destination for each export. JOB is the UUID returned by
submit. Use `--previous UUID` on report for historical comparison. A disconnected
[file-backed console](assessment-console.md) still works with snapshot.json.
Keep file-ledger backups separate from the database.

The manager controls intake, cancellation, fleet inspection and audit.
A reader can retrieve all assessments in its tenant. Treat each worker as
trusted within its tenant. It can claim input and publish only with a
current lease. Never provision the same login in two tenants or share a
worker login among replicas. Disable a compromised login, terminate its
sessions and revoke the membership under administrator control before
replacing it. Never reuse the name of a retired role.

- Omit `--once` to poll continuously. A worker reserves one job at a time
  within the configured millicore, memory and scratch MiB budgets. Enforce
  hard limits externally. Run distinct identities for concurrency.
- The queue holds at most 256 pending jobs per tenant. Each input is
  limited to 4 MiB. Tenants need separate storage and retention budgets.
- Each claim has at most 30 seconds, bounded by the original job deadline.
  Interrupted claims retry with capped backoff up to the requested attempt
  count. Permanent input errors fail. Cancellation fences publication.
  Local decoding can finish after cancellation. Use `cancel --job UUID`,
  `fleet` and `reap` with the manager config. Workers also reap on polls.
- Cache reuse defaults off. Set `--cache SECONDS` only after authenticating
  the feed and configuration manifest and checking remaining validity.
  Bind its exact lowercase SHA-256 via `--revision`. A changed input,
  format or manifest misses the cache. A hit refers to a historical
  assessment. It never refreshes capture time or rechecks vulnerabilities.
  Import a fresh export on feed updates. Results are recomputed and
  verified before delivery. There is no automatic feed subscription here.

## Database-backed assessment console

Migrate to the current schema before starting the new binaries. Enroll a dedicated
console login on the same tenant as the assessment. Use a separate operating
system principal with private connection and console files.

```sh
bin/krino-platform enroll --config "$OWNER" --login billing_console --tenant billing --role console
bin/krino-platform console --config "$CONSOLE_DB" --console-config "$CONSOLE_TLS" --job "$JOB"
```

Use the [console configuration](assessment-console.md) with exactly one
tenant matching the database membership. Omit state, snapshot and results.
Use the same TLS, client identity, revocation, role and checkpoint controls
as the standalone console. The listener stays on IPv4 loopback. The process
operator selects a completed or partial assessment. A browser can neither
select the database identity nor change the job.

A dedicated console login is a trusted review writer for its entire tenant.
Keep it away from browser users, managers and workers. The console verifies
the source and normalized digest on startup. It replays transitions for
that assessment before requests. Reviewer roles and separation of duties
are enforced by the application. Each write compares the previous revision
and records the event and audit row atomically. A conflict requires reloading
the history. If an acknowledgement is lost, verify history before retrying.
A database outage blocks access. After recovery compare the history with
an independent checkpoint. A privileged database administrator can change
stored data. A review approval does not prove technical remediation.

## Recovery and maintenance

1. Drain workers, stop intake and use a separate approved backup identity
   to create a consistent full database archive. FORCE RLS applies to the
   schema owner. Ensure backup authorization covers every row and fail on
   any omission. Protect database roles, TLS material and console state
   separately. Retain the append-only runtime audit in independent immutable
   storage with an approved retention period. Runtime roles cannot update
   or delete audit rows. Database administrators remain trusted.
2. Restore into an isolated empty database with matching roles and ownership
   using `pg_restore --exit-on-error --single-transaction`. Use a trusted
   archive only. Compare tenant mappings, inventories, evidence digests and
   audit history before moving clients. Reap expired leases. Never run
   workers against both restored and primary copies simultaneously.
3. Before upgrade, retain the old binary, take and verify a backup and
   rehearse on the isolated copy. Use `migrate` as the dedicated owner.
   Migrations run under one transaction and advisory lock with stored
   SHA-256 checksums. Stop on drift or a newer schema. Roll back by
   reverting to the verified pre-upgrade database and old binary after
   accounting for any newer writes. No destructive down migration is run.
4. Run `scripts/test_platform.sh` as an unprivileged user with PostgreSQL
   server and client tools, OpenSSL, Python 3 and Go available. It uses a
   private peer socket plus a loopback TLS-only SCRAM reader. It tests
   certificate and password rejection, multi-console conflicts, replay and
   interrupted jobs under the race detector. It restores
   a dump into a second database, compares snapshot and audit bytes and
   cleans up. This drill does not validate production recovery objectives,
   external key custody, cross-region replication or disaster failover.

## Scheduled signed evidence

Migrate to schema 14 with the owner before updating all processes. Stop older writers first. Schema 12 adds authorized scan schedules. Schema 13 adds public CVE projections to new research records and checks consistency within each pinned signal source. Historical rows cannot be backfilled from current material. Retain the original authenticated archives separately. The latest twelve revisions are visible to tenant managers and readers. Direct table access stays disabled.
Schema 6 retains tenant-specific [fleet tasks and notices](software-assurance.md#monitor-a-fleet) in the same backup. Test restore with the same trusted reviewer pins.
Schema 5 preserves existing signed streams and adds the optional
[signed file review watcher](software-assurance.md#follow-an-independently-approved-review-in-postgresql).
It uses the existing tenant queue, workers and audit log. Historical file
review jobs remain partial even with valid reviewer signatures. Registration
is durable. Polling uses a manager process on a trusted host. A stream
belongs to one tenant and one protected coverage policy. Use different names
for independent inventories. The manager controls enrollment and is a
trusted principal. Configure alerts for timer failures, pending, partial,
overdue, failed and expired streams.

```sh
bin/krino-platform track --config "$MANAGER" --stream managed --policy "$POLICY" --interval 3600
bin/krino-platform renew --config "$MANAGER" --stream managed --policy "$POLICY" \
  --input "$SNAPSHOT" --signature "$SIGNATURE" --key "$PRODUCER_PUBLIC_KEY"
bin/krino-platform streams --config "$READER"
bin/krino-platform current --config "$READER" --stream managed --policy "$POLICY" \
  --key "$PRODUCER_PUBLIC_KEY" --format dashboard > "$FRESH_OUTPUT"
```

Use private regular files. Protect the [coverage policy](unified-reporting.md)
and producer key independently of the incoming snapshot and detached raw
Ed25519 signature. The signature covers the exact snapshot bytes. The policy
fixes the expected producer key digest, assets, engines, versions, feed
revisions, lineage and validity. Use a separate trusted producer per tenant.
List every required asset and expected engine in the snapshot. Include
explicit failed or unavailable runs for missing work. Intake rejects a
snapshot whose declared coverage would lose gaps inferred by the policy.

A stream accepts strictly increasing captures. Repeating an identical current
delivery returns the same job and leaves the deadline unchanged. A failed
or cancelled job requires a fresh capture after worker retries are exhausted.
The earliest of the capture interval, policy expiry and maximum age limits
validity. Use an interval of 60 to 2592000 seconds. Keep all clocks synced.
For a feed, producer or interval change approve a new policy with a strictly
later valid_from. Activating it clears the current pointer until the next
signed assessment. The prior evidence remains historical. Receipts preserve
the signature and policy digest. Archive each policy and public key version
independently with backups. Restoring older state requires checking the
current approved policy and last capture against independent records.

The current command rechecks the signature and independent policy before
reporting and refuses unavailable, expired or pending results. Inspect
coverage even after successful verification. The historical job views,
including the console, show what was supplied at capture time. They do not
assert current validity. No feed is downloaded and no live scan is initiated.
Provide a freshly signed capture from the authorized external producer.

The sample [systemd units](../deploy/platform/systemd) check for new deliveries
every five minutes. Create a non-login krino-renew user, protect its 0700
directories, provision the paths in the service and have an administrator
install the reviewed binary and units. Keep the producer away from manager
credentials. Have a trusted local staging service publish the input and
signature via regular owner-only files in the read-only intake directory.
A torn pair fails verification and is retried on the next invocation. Verify
the units with systemd-analyze, test a one-shot invocation and check streams
before enabling the timer. Stop the timer during database maintenance.

## Audit and review checkpoints

The interactive audit command returns at most 256 records per call. Use the
full archive workflow for retention. Keep archives encrypted at rest and
store their checkpoints in a separate immutable location with access logging
and the retention period approved by your records administrator. Use a
trusted local filesystem with hard links and directory sync. Choose new
absolute paths in private directories. Never redirect to an existing anchor.

```sh
umask 077
set -C
bin/krino-platform audit-backup --config "$MANAGER" --output "$FIRST" --initial > "$ANCHOR1"
bin/krino-platform verify-audit --input "$FIRST" --checkpoint "$ANCHOR1"
bin/krino-platform audit-backup --config "$MANAGER" --output "$NEXT" --prior "$ANCHOR1" > "$ANCHOR2"
bin/krino-platform verify-audit --input "$NEXT" --checkpoint "$ANCHOR2"
bin/krino-platform review-checkpoint --config "$CONSOLE_DB" --console-config "$CONSOLE_TLS" --job "$JOB" > "$REVIEW_ANCHOR"
```

Drain all writers including timers, workers and consoles before capturing
a retention point. Sequence values can be allocated before commit. Make
the first export only once under supervision. The second pair of commands
is for a later retention point. Every subsequent backup must check the
independent prior checkpoint. Never replace a failed comparison with a new
initial checkpoint. On failure quarantine the candidate and investigate
late transactions, missing rows, tenant mapping and changes to stored data.

Each export uses one repeatable-read transaction and reads all pages for
one tenant. Its first line contains the schema and tenant. Remaining lines
are JSON events ordered by sequence with gaps permitted between tenants.
The size limit is 1 GiB and the transaction budget is five minutes. Exceeding
either fails the export. No row pruning occurs. Monitor capacity in advance.
An export is usable only after successful command exit and offline verification.
Repeat after database restore using the last independently trusted checkpoint.
The checkpoint contains an unsigned digest. Anyone able to replace both
files can forge an archive. Keep database administrators separate from
records custodians.

Audit rows record review appends. The distinct review checkpoint binds
the complete decisions, subjects and actors to a tenant and assessment
digest. Configure its JSON as the tenant checkpoint in the private console
configuration and retain it separately. Existing prefixes must verify
before a new one is emitted. A database backup remains necessary for
evidence, decisions, policy receipts and workload state.

## Read-only signed stream console

Run a separate instance with a **reader** database login. Use one tenant,
matching the login, in the private TLS configuration. Permit only viewer and
monitor identities. Omit state, results, snapshot and checkpoint. Keep the
existing CA, certificate, revocation, federation and client enrollment checks.
Use a distinct loopback port if a fixed review console is running too.

```sh
bin/krino-platform stream-ready --config "$READER" --stream managed --policy "$POLICY" --key "$KEY"
bin/krino-platform current-console --config "$READER" --stream managed --policy "$POLICY" --key "$KEY" --console-config "$READ_ONLY_TLS"
```

The administrator selects the stream and pins the exact policy and producer
public key at startup. Restart after trust changes. Each authenticated GET
rechecks reader membership, signature, policy, deadline and latest job.
A pending, expired or invalid result returns 503. Check `streams`, producer
clock, key, worker status and due time. Partial evidence retains its gaps.
Readiness confirms a readable signed assessment and can succeed with gaps.

The displayed page remains a point-in-time view. Reload to request newer
evidence. A download link contains the displayed digest. If a replacement
is current, the old link returns 409. Reload and review the replacement
before exporting. Use the fixed job console with a separate console login
for approvals, decision history or original reports. Stream views cannot
submit decisions, choose another job or fall back to earlier results.

## Verify an approved backup before restore

The optional offline commands below bind a complete custom-format
PostgreSQL dump to one tenant audit archive and its checkpoint. A dump
can include every tenant. Restrict it to database recovery personnel.
Use encrypted storage and transport. The manifest provides integrity only.
Repeat with a separate approval for each tenant whose audit history must
be checked.

Quiesce all writers and take the audit backup with the independently
retained prior anchor. Use a trusted PostgreSQL client and an authorized
backup identity to produce a custom-format dump. Work on a protected host
under a 0700 directory with absolute paths to regular owner-only files.
Do not expose credentials on the command line. Set an exclusive output
path for the manifest.

```sh
umask 077
set -C
pg_dump -Fc --file "$DUMP" "$DATABASE"
bin/krino-platform recovery-manifest --dump "$DUMP" --tenant "$TENANT" \
  --audit "$AUDIT" --checkpoint "$ANCHOR" > "$MANIFEST"
sha256sum "$MANIFEST"
```

An independent records custodian must check the source, backup point,
tenant, dump digest, audit prefix and change authorization. Have the
approved signer sign the exact manifest bytes including the final newline
with Ed25519. Store the 64-byte signature and separately retain the
approved SHA-256 in an authenticated recovery register. Never keep a
signing key in the database, cluster or bundle. Pin the approved public
key independently as one canonical PEM SubjectPublicKeyInfo file. Select
the recovery revision from the register, never from the restored media.

On an isolated recovery host, stage a read-only copy under exclusive
custody. Check available space and PostgreSQL version compatibility.
Use the trusted application version that created the manifest.

```sh
bin/krino-platform verify-recovery --dump "$DUMP" --tenant "$TENANT" \
  --audit "$AUDIT" --checkpoint "$ANCHOR" --manifest "$MANIFEST" \
  --signature "$SIGNATURE" --key "$APPROVED_PUBLIC_KEY" \
  --approved-sha256 "$APPROVED_MANIFEST_SHA256"
```

Proceed only on successful exit and while the same files remain protected
against replacement. Verification authenticates bytes. It cannot establish
the safety of SQL, dump consistency or the honesty of the signer. Reject
untrusted sources. Review the archive contents and restore only into an
isolated, empty database under the existing recovery procedure. Verify
roles, migrations, audit prefixes, tenant boundaries, review checkpoints,
stream currency and workload evidence before switching clients. Preserve
the prior database for rollback. The verifier never opens a database,
extracts an archive, runs SQL or performs a restore.

## Execute an independently authorized lab trial

Use an isolated evaluation workstation with a dedicated, single-use
slot and a loopback HTTPS runner. The runner must have no production
permissions. Its local policy must restrict the tenant, application, image
digests and allowed test suite. It must authenticate the client, verify
the permit, recheck the active approval with the change authority, retain
consumed order IDs durably, expire unused reservations and automatically
restore the baseline within 90 seconds on session loss. Stop if any of
these controls are unavailable. The runner is an external prerequisite.

Obtain the canonical `test-order` from the reviewed database and pinned
checkpoint. Have a separate change authority inspect both manifest digests
and the checkpoint and sign the exact order bytes, including the newline,
with an independently provisioned Ed25519 key. Keep the 64-byte signature
in a private file. The private lab profile uses schema `krino.lab/v1`,
`tenant`, integer `port` (1024 to 65535), absolute private file paths
`ca`, `certificate`, `key` and `authority_ed25519` (raw public key encoded
as unpadded base64url). Use dedicated lab keys and CA. The runner needs
an IP SAN for 127.0.0.1 and mutual TLS 1.3. Protect the profile and release
authority independently from the submitter.

```sh
krino-platform exercise-test --config "$REVIEW" --job "$JOB" --console-config "$CONSOLE" \
  --index "$INDEX" --candidate "$CANDIDATE" --lab "$LAB_PROFILE" --permit "$PERMIT"
```

The client reconstructs the order from the current review log. It POSTs
the same JSON object to `/v1/lab/reserve`, `test`, `restore`, then `inspect`
under the same prefix. The object includes `schema` equal to
`krino.lab-request/v1`, a fresh 64-hex `trial`, the `order` object and
`permit` as padded standard base64. The runner should compare the order
object with a separately retained canonical order, verify its signature
and compute the hash over that original file. Reserve must never change
workload state. Reject late tests after a restore or expired reservation.
Each operation has a 15-second HTTP limit. Return HTTP 200 with exactly
`application/json` and the five fields `trial`, `order_sha256`, `phase`
(operation name), `healthy` (true) and `manifest`. Observe the candidate
on test and the original baseline on every other operation. Inspect
must read actual state independently of the restore response.

Cancellation or a lost test reply still triggers bounded restoration and
inspection. On unconfirmed recovery quarantine the slot, inspect it out
of band and verify both baseline digest and functional health. Never
retry a consumed order. A successful observation leaves the ledger open.
Run `verify-test` against the independent assessment, signed receipt and
retained logs. Production changes require separate approval and independent
post-change verification.
