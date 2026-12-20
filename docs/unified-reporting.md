# Unified reporting

Default to an executive summary with progressive drill-down: portfolio > workload/application > corrective action > finding > scanner evidence. All views derive from the same immutable assessment snapshots.

## Registry observations

The [image review](registry-profiles.md#follow-a-finding) distinguishes the catalog poll deadline, the report capture time and the feed label. A declared timestamp cannot establish database freshness. The display excludes captures outside 24 hours from its latest counts and marks them historical. Stale, unsupported or incomplete selected runs retain their individual statuses and evidence. A zero-observation complete scope means none reported in that input only.

Each explicitly associated repository and platform manifest contributes its newest report per application, preferring non-example observations. Equal timestamps retain job history ordering. The summary counts distinct advisory identifiers, distinct CVEs, repository images with findings, normalized finding instances and contributing observations separately. Exact duplicate snapshots contribute once. No scanner is borrowed from an earlier profile. Aggregate counts describe saved claims across reports with different coverage and dates. They do not establish a common feed, deployment identity, independent acceptance or absence of vulnerabilities. See the selected capture for the denominator, source and original evidence.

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
- Missing/failed coverage remains visible at every summary level. The dashboard and print summary show positive observations during partial coverage. A dash or unknown count means the category could not be cleared, even when a different category has observations. Review the engine breakdown before comparing workloads.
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

## Import saved scanner results

Use `krino import-results` to turn embedded, previously saved JSON reports into
an unsigned `krino.snapshot/v1`. It reads local regular files. It never runs
a scanner, reads an image, follows report URLs or requests credentials.
The [synthetic example](../testdata/results.json) includes two applications.

```sh
umask 077
bin/krino import-results --input testdata/results.json --output snapshot.json
bin/krino report --snapshot snapshot.json --format html > report.html
bin/krino report --snapshot snapshot.json --format csv > report.csv
bin/krino report --snapshot snapshot.json --application 'Demo checkout' --require-complete --format json
```

There are six observations of three instances across two advisory IDs. All
four sources report one instance but disagree on the proposed fix. Two
instances have only one reporting source. Demo billing has three gaps
(timeout, unavailable and missing). A single source cannot establish a false
positive. The checkout filter by itself says nothing about billing coverage.

### Select expected scanners

The [evaluation profile selector](registry-profiles.md#select-and-review) applies this policy to saved results and combined reports. The platform preserves the original selection during replay.

For authorized saved inputs, the CLI accepts one explicit list for the
entire import. For example, when only Trivy and Grype were commissioned, use
`krino import-results --input pair.json --scanners trivy,grype --output new.json`.
The same flag works with separate report files. Choose any of the 15 nonempty
subsets of `krino,trivy,grype,clair`. Omission preserves the four-engine default.
Use separate imports for different policies. Pass the intended scope before
reviewing findings. Never remove a missing scanner to make a check green.

Out-of-scope runs, duplicate names and unsupported names reject the import.
Missing selected reports remain gaps. Separate vendor documents stay partial.
`--require-complete` checks only the declared scope after export. A complete
unsigned input cannot satisfy independent assurance. The flag neither invokes
scanners nor changes dashboard defaults, signed policies or release gates.

### Combine separate reports for one image

In the Linux evaluation, sign in with the analyst key. Select **Vulnerabilities →
Containers and registries → Continue → Continue → Combine image reports**.
Enter one application, its trusted platform manifest digest and the capture time
for this evidence set. Choose files by format, confirm authorization and review
the selection. Use only sanitized, licensed inputs. **My assessments** retains
the source envelope, including the full base64 files. Do not include credentials,
restricted content or personal data. Use **Reports → Stored assessment input**
to retrieve it. Base64 provides no confidentiality.

The CLI accepts the same set of local files without the dashboard. Omit absent
formats. Use a new private output path. Keep immutable originals separately.

```sh
umask 077
bin/krino import-results --manifest "$PLATFORM_MANIFEST" --application "$APP" \
  --captured "$CAPTURED_RFC3339" --cyclonedx inventory.cdx.json \
  --trivy trivy.json --grype grype.json --clair clair.json --krino native.json \
  --openvex statements.json --xccdf results.xml --oval definitions.xml \
  --output snapshot.json
bin/krino report --snapshot snapshot.json --format dashboard > review.html
bin/krino report --snapshot snapshot.json --format json > assessment.json
```

The supported subsets have deliberately narrow identity requirements.

- Use one file per format. Supply a matching JSON SBOM with scanner files.
  **CycloneDX 1.4–1.6** needs a container metadata component with a single
  SHA-256 manifest hash. Use a flat component list with name, version and a
  versioned PURL. Use a stable `bom-ref` matching native component IDs.
  Nested components and embedded vulnerability lists are unsupported.
- Alternatively use **SPDX 2.2/2.3 JSON** with `--spdx`. Supply one
  `documentDescribes` root package with the platform manifest SHA256
  checksum and other packages with SPDXID, name, versionInfo and one
  purl external reference. Use SPDXIDs for native references. If both
  SBOMs are supplied their package coordinates must agree. CycloneDX
  IDs take precedence. Ambiguous installations, unsupported naming
  conventions or mismatched versions need review outside the importer.
  Never rewrite an unrelated digest or hostname to force a match.
- Scanner files follow the engine table below. Clair package IDs are resolved
  only for unambiguous name/version pairs. Every separate scanner file is
  **partial** because its feed freshness, scope and execution are unverified.
  Missing reports remain gaps. A complete run cannot be inferred from a
  successful import. The signed image evidence producer rejects attachments.
- **OpenVEX 0.2.0** accepts Krino's product-level subset. Supply a document ID,
  author, positive version, timestamp and dated or undated statements with a
  vulnerability name and one product whose `@id` is the manifest digest.
  Do not supply subcomponents. An affected statement requires an action.
  A not-affected statement needs a justification or impact statement.
  Review the claim against the original file. It never excludes findings,
  authorizes remediation, proves closure or counts as a fifth scanner.
- **OpenSCAP** XCCDF 1.2 and OVAL results must name the exact manifest
  target. Review the control results separately. A hostname-scoped result
  belongs in its own workload assessment. Controls, SBOMs and VEX can be
  imported alone and do not establish vulnerability coverage.
- For API consumers, `assets[].documents` maps the lowercase CLI format
  names to base64 file bytes in the existing exchange. This alternative
  can omit `runs` and derive `components` from the SBOM. Each SHA-256 in
  `imported_evidence` covers the entire decoded file. Keep the total input
  under 4 MiB after encoding and the normalized snapshot under 4 MiB.
  Large reports require a separate bounded storage workflow.

Open **Overview → Imported evidence** to search packages and inspect hashes.
In **Vulnerabilities**, compare observations and supplier statements. The
security engineer view explains recognized, unambiguous CWE and CVSS
evidence. Capture time is operator-supplied. Missing exploitation evidence,
runtime use, impact or vendor support remains unknown. **Remediation** groups
eligible proposals. Resolve conflicting fixes and verify support before testing.

For the separate [approved certifi trial](../deploy/automation/lab/README.md),
retain the raw observations privately. In a saved local assessment use
**Automation → Inspect a separate lab trial** to review its `observations.json`
(up to 4 KiB). The analyst-only check recomputes the pinned validation rules
without persisting the file. A blocked candidate or inconsistent recovery
cannot pass. This replay is unauthenticated evidence of a separate experiment.
It cannot bind a package trial to your image, authorize a job, change a task
or establish independent verification. For Debian and EL9 restrictions see
[package trials](../deploy/automation/package-trials.md).

### Exchange contract for krino.results/v1

- The root contains `schema`, RFC 3339 `captured_at` and a nonempty `assets`
  array. Each asset has a unique `id` (nonzero manifest digest, `sha256:`
  followed by 64 lowercase hex digits), `application`, nonempty `components`
  and `runs`. Use a specific platform manifest. Registry tags, config hashes
  and multi-platform index digests are not interchangeable.
- Each component has a unique occurrence `id`, normalized package `type`,
  `name`, `version` and optional unique `clair_id`. Use the package types
  defined in pkg/ingest, e.g. deb for Debian and golang with no leading v
  on the version. The triple (type, name, version) must identify one
  occurrence. Ambiguous repeated installations are unsupported in v1.
- Declare at most one run per `engine`. All selected engines (default all four) count toward
  coverage, including omitted runs. A `complete` run needs `version`, `feed`
  (specific revision) and an embedded `report` object. Optional `lineage`
  identifies shared upstream intelligence. The importer checks embedded
  Trivy and Grype version labels when present.
- Other `status` values are `partial`, `stale`, `failed`, `timed_out`,
  `cancelled` and `unknown`. These can include conforming observations.
  Omit the report for `unavailable`, `unsupported` or `not_selected`.
  Unknown exchange fields, duplicate keys, conflicting identities, unmapped
  findings and malformed reports fail the entire import before publication.
  Additional vendor fields such as descriptions and URLs are ignored.

| Engine | Accepted embedded object and limitations |
|---|---|
| krino | Object with matching `asset` and snapshot `observations` array. Component ID and installed version must match inventory. Priority needs a rationale. Use the existing bundle reader for legacy bundles. |
| trivy | SchemaVersion 2 container_image, matching Metadata.RepoDigests and package Results with Class os-pkgs or lang-pkgs, Type and a vulnerability array or populated Packages. Negative and investigation claims remain visible. A fixed version describes a candidate. Nonempty ModifiedFindings is unsupported. |
| grype | Image report with grype descriptor, source.target.manifestDigest or repoDigests, and matches array. All digests must agree. Only an explicit unambiguous related CVE can replace a GHSA grouping key. Multiple alternative fixes and nonempty ignoredMatches are unsupported. |
| clair | ClairCore VulnerabilityReport subset with matching manifest_hash, packages, vulnerabilities and package_vulnerabilities maps. Map IDs must match object IDs. Every linked package needs a matching clair_id, name and version. Duplicate, dangling or orphan advisory references fail. Uses normalized_severity and fixed_in_version. |

Input and normalized output are each limited to 4 MiB, 200,000 JSON tokens
and depth 32. Limits include 1,000 assets and 10,000 observations. Use
`report.ImportResults(reader, writer)` to return the gap count and error in Go.
The CLI writes stdout by default. For a private file use `--output` in a
trusted directory supporting hard links. It publishes mode 0600 on Linux
without replacing an existing destination. Use a read-only source directory.
With `--require-complete`, a valid incomplete snapshot is written for review
and then the process exits nonzero. Never treat file existence as success.

Each `source_sha256` fingerprints the exact embedded report object bytes,
including internal whitespace. `source_advisory` preserves the original vendor
ID when grouped under an alias. Retain immutable originals separately with
access controls. A fingerprint cannot authenticate origin, establish freshness
or prove that a scanner ran. Check the inventory, feed and original evidence
independently before signing. Use verified portfolio mode for policy-wide
coverage. See the [restricted import Job](../deploy/results/README.md).

### Risk evidence and joint remediation review

Run this example in a private output directory using the built CLI.

```sh
bin/krino report --snapshot testdata/coordination.json --format dashboard > review.html
```

Open Remediation and expand Shared changes. The same component, installed
version and proposed change must match exactly in at least two applications.
A shared estimate counts each instance once and each advisory once across
applications. It overlaps application estimates. A missing or incomplete
run on the asset, a disagreement, a negative or uncertain disposition,
suppression or a signed false-positive review excludes that instance from
coordination. Sort by urgent instances, total instances, then distinct
advisories. Verify package identity, target compatibility, ownership and
evidence separately. These are candidates for shared testing. They do not
prove a single deployment can remediate every instance.

An asset in a snapshot or saved-results document may specify
`review_after` as up to 32 unique asset IDs from that document. Earlier
review waves precede dependent workloads. Unknown IDs, cycles and duplicate
dependencies fail validation. Filtered reports omit the entire order. The
order is advisory, never an execution or approval grant.

Snapshot observations and native saved observations accept an optional
`context` object. Omit unknown fields. The following values describe
source assertions at capture time.

| Field | Accepted values |
|---|---|
| cvss | Number from 0 through 10 |
| kev | listed, not_listed |
| ssvc | track, track_star, attend, act |
| exposure | public, internal, isolated |
| reachability | reachable, unreachable |
| runtime | unobserved, installed_only, loaded, executed, network_exposed |
| privileges | standard, elevated, privileged |
| business_impact | low, moderate, high, critical |
| blast_radius | local, service, cluster, enterprise |

The report records mismatched context as disagreement. The dashboard,
JSON, HTML, PDF print view and tabular exports share a review priority.
Source severity and EPSS retain their existing thresholds. KEV listing,
SSVC act or CVSS at least 9 raise priority to urgent. A single observation
can also support urgent review if it reports public exposure, execution
or reachability, and high potential impact together. Here high potential
impact means critical business impact, privileged execution or cluster
or enterprise blast radius. A high or critical business impact, public
exposure, elevated or privileged execution, reachable or active code,
cluster or enterprise impact, SSVC attend or CVSS at least 7 warrants
at least high priority. Loaded code alone does not establish execution.
Priority reflects supplied evidence, without calibrated probability or
independent verification. Preserve evidence for missing and disputed claims.

### Offline workload and control evidence

Use the [synthetic snapshot](../testdata/workloads.json) as the input
contract for optional asset-level `posture` data in `krino.snapshot/v1`.
Run `bin/krino report --snapshot testdata/workloads.json --format dashboard`
in a private directory with output redirected to an HTML file. Open
**All tools** and select **Workload and control evidence**. Use the application
and type filters, expand a record and follow its associated findings.
Remediation highlights records that need review. Human approval still
applies only to individual proposed vulnerability changes.

Each profile is scoped to one asset. Use unique asset IDs across clusters.
The dashboard, print view, static HTML, JSON and tabular exports separate
these checks from scanner counts. The same snapshot signature covers
posture fields when supplied. The independent coverage policy checks
declared scanner runs and does not require particular posture fields.
`--require-complete` remains a scanner coverage gate. It cannot certify
controls. Only supplied profile elements are assessed. A profile cannot
declare an entire framework complete.

- **Kubernetes and OpenShift** accept cluster, namespace, exposure, counts
  of selected ingress and egress policies, flagged grants and host access.
  Export one cluster at a time. The native Kubernetes object reader now
  evaluates networking.k8s.io/v1 NetworkPolicy pod selectors by namespace,
  including matchExpressions. Native bundle reports project placement,
  reported exposure, positive host access evidence, known RBAC risk counts
  and policy counts. No Secret values or raw bindings are needed. Missing
  policy inventory is distinct from zero matches in supplied policies.
  Counts do not establish allowed paths, default denial or CNI enforcement.
  Bound local exports to 64 MiB, 100,000 objects including list wrappers,
  eight nesting levels and 4,096 policies. Use regular files and unambiguous
  JSON or YAML. Export active policies without duplicate object identities.
- **Hosts and VMs** accept Linux or Windows, a release or servicing build,
  a package count, vendor advisory and reported patch state (current, pending
  or unsupported). Platforms are vmware, nutanix, openshift_virtualization,
  physical and unspecified. These identify the supplied inventory source.
  A current claim without an advisory needs more evidence. Native node, VM
  and disk inventories supply OS, release and package counts when present.
  Preserve per-package advisories and proposals in scanner observations.
  No provider login, disk mounting or patch execution occurs in reporting.
- **AI** accepts GPU, driver, CUDA, public inference and authentication claims
  plus up to 128 unique model names, formats, digests, signature claims and
  provenance fingerprints. Supplied signature states are verified, invalid
  and unsigned. A verified claim requires an artifact digest. The importer
  neither loads artifacts nor verifies these signatures. Pickle-like formats
  require review. Other formats have no safety guarantee. Use normal scanner
  observations for dependencies and mark unsupported runs explicitly.
- **Control evidence** accepts up to 256 unique framework and control pairs
  per asset. An automated result or manual attestation requires pass, fail
  or inconclusive and an evidence SHA-256. An exception requires a SHA-256
  and an inclusive UTC end date evaluated at capture. Missing evidence and
  independent review are distinct states with no outcome. Provide a new
  assessment to reevaluate dates. Preserve original evidence and verify
  authorization separately. No benchmark content or certification is bundled.

Across the snapshot at most 10,000 derived checks may be emitted. All
profiles are validated before filtering. Public service exposure, disabled
inference authentication, host access or flagged grants raise review
priority for findings on that asset to at least high. This does not assert
that a particular component is reachable or exploited. The supplied data
may be stale or incomplete. Verify applicability in the source environment.

### Portfolio SARIF

Use `krino report --snapshot FILE --format sarif --require-complete` or
the authenticated SARIF download. For a current stream, use the dashboard's
digest-pinned link. A stale selection returns HTTP 409. This SARIF 2.1.0
profile uses logical module locations. It cannot supply source file positions.
It includes one result per instance, the original observations in instance
properties, and run-level coverage, posture and review metadata. Only a
verified false-positive review supplies an external suppression. Missing
policy or scanner coverage sets executionSuccessful to false when the
assessment records gaps. Check this flag even for an empty results list.
Use the signed originals for verification and keep exports tenant-private.

## Search and export local history

In My assessments open **Find a task** and choose **Assessment reports**. Once the first assessment is saved, use **Filter and export reports** to search by name, source, type, job ID or revision. Sort by submission time or name. Clear filters to restore all jobs. Opening an assessment gives the supporting report. Comparing captures still uses the full authorized history, including earlier records hidden by filters.

CSV, JSON and print (including Save as PDF in Chromium) cover the displayed jobs only. Exports retain the capture identity and local report path. Share them only with authorized recipients. Search text stays in memory. These unsigned summaries count jobs, so repeat scans can cover the same asset. Partial captures keep their report links and positive counts. Empty counts are unknown. Neither a failed job nor a posture-only observation supplies a clean vulnerability assessment.

Analysts can also use **Find a task** to open the registry picker, scanner, workload checks, signed AI observations and scanner policy. The integrations view reads approved database availability when its engine panel opens. Reopen it to refresh. Policy availability does not guarantee successful execution.
