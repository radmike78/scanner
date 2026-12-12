# Unified reporting

Default to an executive summary with progressive drill-down: portfolio > workload/application > corrective action > finding > scanner evidence. All views derive from the same immutable assessment snapshots.

## Scope and aggregation
Allow any combination of containers, Kubernetes, VMs/hosts and AI workloads; filter by application, environment, owner, asset, cluster, scan time and scanner. Support saved scopes. Deduplicate using canonical asset identity, component identity/location and advisory aliases; preserve distinct affected instances and original observations. Never sum scanner totals as unique findings. Distinguish unique CVEs, affected instances and raw observations. Record snapshot timestamps, coverage, stale data and failed/unsupported scans. Do not interpret absent observations as remediation.

## Independent dimensions
- Severity: vendor/CVSS source and version.
- Confidence: confirmed, corroborated, single-source, disputed, unknown, verified false positive; distinguish scanner coverage and shared feed lineage. Consensus is not proof and disagreement is not false positive.
- Exploitability: KEV, EPSS probability/date, exposure, reachability, prerequisites, runtime evidence and unknowns. Absence of evidence is not evidence of absence.
- Impact: asset criticality, data sensitivity, privilege, lateral movement, availability and blast radius; distinguish observed from inferred consequences.
- Priority: explainable policy combining the above, with explicit overrides, missing-data handling and audit trail. Never downgrade solely for lack of scanner agreement.

## Report levels
1. Executive: urgent risks, affected business services, top corrective actions, trend, coverage caveats.
2. Operations: grouped fixes, owner, due date, affected assets, validation and rollback status.
3. Technical: CVE, package/version/path, scanner observations, advisory sources, disagreement explanation, exposure, risk rationale and remediation evidence.
4. Audit: immutable snapshot identifiers, policy version, feed timestamps, exceptions, approvals and scan errors.

Support HTML/PDF summaries, CSV/JSON detailed exports, SARIF where applicable; exports honor authorization and redact secrets. Scope and counting definitions must appear in every report. Provide accessible charts, printable layouts and no mandatory external AI. Show verified false positives separately from unresolved disagreement, accepted risk and low priority. Include evidence for closure and reopen on regression.

## Acceptance criteria
- Mixed workload scopes and application filters produce reproducible deduplicated counts.
- Scanner agreement never suppresses single-source findings.
- Missing/failed coverage remains visible at every summary level.
- Every priority has a human-readable rationale and traceable evidence.
- Summary counts reconcile with drill-down and export.
- Tenant boundaries and RBAC enforced on queries and exports.
- Synthetic fixtures test alias collisions, duplicate observations, shared feed correlation, stale snapshots, disputed findings and remediation regressions.

## Offline assessment reports

Build with Go 1.27.5 and `make build`. From the repository root, use a private
working directory for exports. These fixtures contain synthetic data only.
The examples use local files and need no registry, container engine or service.

```sh
umask 077
bin/krino report --snapshot testdata/portfolio.json \
  --previous testdata/portfolio-previous.json --format html > assessment.html
bin/krino report --snapshot testdata/portfolio.json --application Billing --format csv > billing.csv
bin/krino report --bundle testdata/example-bundle.json > assessment.json
```

Open the HTML locally. Start with coverage, then expand an instance to inspect
individual observations. The demo contains three assets and three coverage gaps.
Six observations describe four instances of three distinct advisories. One proposed
change could address three instances across two assets. The remaining instance
has two conflicting proposals. DEMO-099 disappears when an engine times out.
Its resolution is unknown. No real scanner ran to produce this fixture.

The default exit code describes report generation. Add `--require-complete` to
emit the report and then return a failure for any current coverage gap. A successful
gate means only that the declared runs reported completion. Verify the expected
scope against an independent inventory before relying on it. See [signed snapshot verification](#verify-a-signed-snapshot-against-independent-coverage). If filtering returns
no assets, check the exact case of the application in both inputs. When a report
fails, discard any partial output. Never redirect output over the source file.

### Input contract for krino.snapshot/v1

The [sample](../testdata/portfolio.json) is the canonical example. Producers supply
normalized, sanitized observations from saved assessments. This command does
not parse raw vendor files, contact engines, infer aliases, authenticate producers
or validate claims against a feed. Archive originals separately under access
control. Preserve a protected mapping from the snapshot SHA-256, asset, engine
and one-based observation ordinal to the original record.

| Field | Meaning |
|---|---|
| schema, captured_at, assets | Literal `krino.snapshot/v1`, RFC 3339 capture time, array of 1–1,000 assets |
| id, kind, application | Unique asset ID including platform where relevant, workload kind, application name. Use stable IDs across snapshots. |
| expected | 1–16 distinct engine names matching `[a-z0-9][a-z0-9._-]{0,62}` per asset |
| runs | At most one run per expected engine. Omissions produce `missing` coverage. |
| engine, status | Engine name and one of `complete`, `partial`, `failed`, `cancelled`, `timed_out`, `stale`, `unknown`, `unsupported`, `unavailable`, `not_selected` |
| version, feed, observations | Required for complete runs. Supply engine version, feed revision and an explicit array, even when empty. Unexecuted runs cannot contain observations. |
| advisory, component, installed | Exact advisory ID, installation-specific component ID including location, installed version. Only vulnerability records are in scope. |
| proposal, severity, epss | Optional human-readable change, source severity and probability in [0,1]. Null or omitted probability means unknown. |
| disposition | Optional source claim of `affected`, `not_affected`, `fixed`, `under_investigation`, `suppressed` or `unknown`. No claim verifies a false positive. |

Use a single UTF-8 JSON document up to 4 MiB, 200,000 tokens, depth 32 and
10,000 observations. Use printable labels up to 256 bytes without surrounding
whitespace. Duplicate JSON keys, unexpected v1 fields, repeated assets and
ambiguous run identities are rejected. Split large assessments by application.
Never place credentials, customer data, log excerpts or private URLs in labels.

### Output contract for krino.report/v1

JSON preserves separate coverage, proposals, instances and per-source evidence.
Each exact application, asset ID, kind, advisory, component and installed version
tuple counts once. Multiple observations from the same engine count once in its
reporting engine list. Identical feed revisions remain visible. Counts include
disputed and suppressed observations. They do not certify affectedness.
Nonempty proposals group by exact application and change text. Conflicting
proposals or any explicit disposition other than affected exclude the instance
from estimates. Review every estimate, particularly when coverage is incomplete.

The application filter is a view, never an access control. Use one authorized
scope per input. The SHA-256 covers the entire original input including whitespace.
Comparisons require a strictly earlier capture with the same filter. Identities
that change version or scope can appear in both change lists. An item missing
today is never called fixed. Compare only compatible asset populations.

CSV rows distinguish summary, coverage, proposal and individual observation
records, plus optional comparison and change records. Join observations to
coverage by asset and engine. Import identifiers as text. Potential spreadsheet
formulas are prefixed with an apostrophe. HTML has no scripts or network
dependencies. Inspect the full JSON for machine processing.

For `--bundle`, capture time is the latest inventory collection time. Application
comes from the application label or defaults to `unassigned`. Bundle coverage
is unknown or partial because there is no expected-run manifest. Bundle ordinals
reference the original findings array. EPSS zero in a bundle is indistinguishable
from missing. Unmapped vulnerability records cause an error. The export omits
raw descriptions and runtime payloads. Review all exported identifiers and
proposal text before sharing. There is no automatic tenant isolation or DLP.

### Interpreting overlapping claims

Optional run field `lineage` identifies a declared upstream intelligence
source. Optional observation field `impact` is a source claim. Supply
`priority` and `rationale` together or omit both. Use the existing label
limits. Include only explanations approved for export. Bundle documents
do not opt in to exporting free-form score reasons.

The one, two and three-or-more counts partition reported instances by
distinct engine, including evidence from incomplete runs. The overlapping
`all_declared_reported` count requires two or more declared engines and
every expected run completing with an observation for the instance.
This measures reporting overlap. Affectedness, severity, priority and
proposal disagreements are separate. Missing observations imply no
opinion. Review coverage even when every engine reported the instance.
Shared lineage requires matching explicit labels on distinct reporting
engines. Equal revision strings alone establish no common origin.
CSV coverage rows carry the lineage for each engine.

### Offline review of false positives

Use a dedicated independent reviewer and obtain their trusted Ed25519
public key out of band. Keep private keys outside Krino. An example
review document follows. Replace the digest with the full report
`snapshot_sha256` and use the exact six identity fields from each instance.

```json
{
  "schema": "krino.review/v1",
  "snapshot_sha256": "<64 lowercase hex characters>",
  "reviewer": "Independent QA",
  "issued_at": "2026-12-12T00:00:00Z",
  "expires_at": "2026-12-19T00:00:00Z",
  "decisions": [
    {
      "application": "Billing", "asset": "billing-image",
      "kind": "container_image", "component": "/app/catalog",
      "installed": "2.1", "advisory": "DEMO-102",
      "verdict": "false_positive", "reason": "Synthetic fixture review",
      "evidence_ref": "QA-EXAMPLE"
    }
  ]
}
```

The reviewer signs the exact file bytes with Ed25519. Supply the original
file (up to 1 MiB), the detached 64-byte binary signature and one canonical
PKIX PUBLIC KEY PEM (LF line endings, up to 4096 bytes).

```sh
bin/krino report --snapshot testdata/portfolio.json \
  --review review.json --review-signature review.sig --review-key reviewer.pem
```

Issue the review at or after snapshot capture. A future, expired, duplicated,
unknown or out-of-scope decision rejects the entire review before output.
Each report accepts one signed set. Recheck on use with a trusted clock and a
current key. Retain the inputs separately. A signature establishes possession
of the signing key. Validate the reviewer identity, authority, independence,
revocation status and referenced evidence separately. No review changes raw
observations, disagreement counts, coverage gates or historical identities.
Reviewed false positives are excluded from proposed fix totals.

### Verify a signed snapshot against independent coverage

Use this mode when the report producer must not decide which assets and
engines count toward completion. Keep the coverage policy and producer key
in a protected inventory controlled separately from the incoming evidence.
Only a trusted operator should be able to change the policy, key paths or CLI
arguments. The policy is a local trust anchor. Never accept a replacement
policy or public key from the evidence directory. Authorize the full inventory
before filtering. Outputs can disclose missing assets and total gap counts.

```sh
umask 077
bin/krino report --snapshot incoming/current.json \
  --snapshot-signature incoming/current.sig \
  --snapshot-key trusted/producer.pem \
  --coverage-policy trusted/coverage.json --format html > assessment.html
```

The producer signs the exact bytes of one `krino.snapshot/v1` file using
Ed25519. Supply a detached 64-byte binary signature. The public key must be
one canonical PKIX PUBLIC KEY PEM with LF endings. Check its identity out of
band. Obtain the policy fingerprint using
`openssl pkey -pubin -in trusted/producer.pem -outform DER | sha256sum`.
The private signing key stays outside the report consumer.

Use the following policy shape. Replace the placeholder fingerprint with
64 lowercase hexadecimal characters. Set the dates, validity period,
inventory and feed revisions from independent approvals.

```json
{
  "schema": "krino.coverage/v1",
  "producer_key_sha256": "<SHA-256 of the public key DER>",
  "valid_from": "2026-12-12T00:00:00Z",
  "expires_at": "2026-12-19T00:00:00Z",
  "max_age_seconds": 86400,
  "assets": [
    {
      "id": "billing-worker", "application": "Billing", "kind": "running_vm",
      "engines": [
        {"engine": "inventory", "version": "demo", "feed": "synthetic-3"}
      ]
    }
  ]
}
```

- The same JSON limits apply to policy and snapshot. Each policy asset has
  1–16 distinct engines. Pin version, feed and optional lineage exactly.
  The policy must cover all assets, including ones outside a selected view.
- Use a trusted clock. Capture must fall at or after valid_from and no later
  than verification. The earlier of policy expiry and capture plus the
  positive maximum age is the exclusive deadline. Reverify the original
  inputs before relying on a saved export.
- Invalid signature, untrusted key, expiry, added scope, changed asset
  identity or different version, feed or lineage on a completed run causes
  failure before report output. Missing assets or engines become explicit
  missing runs. Failed and partial observations remain visible.
- Verified mode always returns failure **after** writing a report if any
  current policy run is incomplete, including outside `--application`.
  Check process status and inspect the report. The policy-wide gap count
  is in `snapshot_authentication.policy_incomplete_runs` in JSON and the
  corresponding CSV record. Filtered totals describe the selected view.
- For comparison use `--previous` and `--previous-signature` together.
  Both snapshots must still be valid under the same policy and key.
  An optional signed review must use a separate key. Confirm actual
  reviewer independence separately. Legacy bundles use the original mode.
- An authenticated statement can still be wrong. The consumer checks
  declared revision labels, without inspecting the feed contents or
  proving worker execution. Keep immutable originals, track revocations
  and prevent replay of older unexpired data outside this CLI.
