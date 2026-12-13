# PostgreSQL assessment service

The optional `cmd/krino-platform` process runs bounded jobs over **saved**
`krino.results/v1` and `krino.snapshot/v1` files. Each worker normalizes
evidence, computes portfolio risk, records workload identity and counts,
and preserves gap status. No command in this process launches a scanner.
Use the standalone CLI unchanged when a database is unavailable.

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

Migrate to schema 3 before starting the new binaries. Enroll a dedicated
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
