# Assessment workspace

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
  Only the authenticated service can record review decisions.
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
  testing review history and raw report objects.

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
Roles share normalized evidence and review history within the assigned
tenant. Grant the entire tenant's read scope only to authorized personnel.

| Role | Additional permission |
|---|---|
| viewer | None |
| analyst | Request review of a proposed change with a reason |
| approver | Approve testing or request changes with a reason, using a distinct identity and key |
| custodian | Download exact embedded source objects by SHA-256, including vendor fields omitted from the normalized view |

Separate the analyst and approver as people. Restrict custodian assignments
and inspect the source data classification first. Approvals record a human
decision to test. They never authorize deployment, execution or closure.
A rejection permits resubmission. A fresh assessment has a separate queue.
Do not reuse actor IDs. For renewal or revocation, stop the process, replace
the affected pins and certificates and restart. No online revocation check
or identity-provider integration is included.

### Local interface and recovery

- Authenticated GET /health and /ready return 204 when the loaded tenant
  can be served. These do not validate feeds, disk space or scanner status.
  GET /assessment.json, /assessment.csv and /assessment.xlsx download the
  current portfolio. GET /source/{sha256} requires custodian access.
- POST /decision requires a same-origin Origin, X-Krino-Intent set to
  review and application/json. The UI sends the snapshot digest, revision
  (event count), zero-based portfolio index, subject (identity and proposal
  hash), action (request, approve or reject) and a printable reason up to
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
  potential loss. A missing log looks like a new queue. Corrupt or mismatched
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
