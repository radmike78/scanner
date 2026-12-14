# Workload evidence producers

Use `krino attach-evidence --snapshot base.json --input collection.json --output enriched.json`
in a trusted producer directory before signing the new snapshot. This offline
step has no credential or network options. Keep the source exports in the
tenant's protected evidence store. Match the collection digest in the output
against the original bytes. Verify provenance, scope and retention separately.
A matching hash binds bytes, without authenticating the collector or the
asset association it supplies.

Both inputs are bounded to 4 MiB. The base is an unsigned
[Krino snapshot](unified-reporting.md) with declared workload IDs, applications,
kinds, expected engines and runs. Compute the lowercase SHA-256 of the exact
base bytes. Provide a JSON document shaped like this, replacing the placeholder.

```json
{
  "schema":"krino.collection/v1",
  "snapshot_sha256":"REPLACE_WITH_BASE_DIGEST",
  "items":[
    {"asset":"guest","guest":{
      "source":"manager-a","platform":"vmware","id":"vm-4",
      "object":{"vm":"vm-4"},"os":"windows","release":"Server 2022",
      "installed":[{"name":"KB-example","version":"1"}],
      "advisory":"approved-baseline","required":[{"name":"KB-example","version":"2"}]
    }}
  ]
}
```

Each item supplies one new domain for one asset. Duplicate assets, conflicting
posture, ambiguous source identities and bad evidence reject the whole file.
The producer writes a new private file. It never overwrites an input, promotes
a run to complete, or emits a scanner finding. Verify the new file through
`krino report --snapshot enriched.json --require-complete` to enforce run
coverage separately. An inventory-only input should still fail that gate.

## Pods and runtime

For a Kubernetes or OpenShift asset, use an item with `asset` and `pod`.
Set `pod.cluster` to the trusted cluster identity and `pod.object` to a
saved core/v1 Pod with UID, namespace, creationTimestamp and spec. Include
container, init, ephemeral and host security fields. Strip secrets and
environment variables before transfer. A partial object can hide settings.
Evaluate each cluster separately, including when pod UIDs coincide.

Optional `pod.falco` is an array of at most 4,096 exported Falco JSON records.
The isolated collector must supply rule, priority, RFC3339 time and
`output_fields` containing `k8s.pod.uid`, `k8s.ns.name` and a trusted
`k8s.cluster.name` enrichment. Alerts outside the pod creation to snapshot
window reject the import. Counts are records, including any retransmissions.
No raw command lines are copied. A zero count leaves coverage unknown.
Live sensor deployment, authenticated transport, health and loss are pending.

## Offline guest package exports

For one Linux or Windows guest, replace the inline installed array with
a package_export object. Keep the existing manager identity, guest OS,
release and baseline. Include exactly one guest per separate export.

```json
"package_export": {
  "format": "dpkg-query",
  "sha256": "<lowercase SHA-256 of the exact package file>"
}
```

```sh
krino attach-evidence --snapshot inventory.json --input collection.json \
  --packages /private/packages --output enriched.json
```

Use an authorized disposable collector and an already available, trusted
read-only snapshot. Neither the management data nor the package file can
choose a path. Krino does not mount disks, start a VM, run guest code or
invoke a package manager. Preserve the original capture and verify its
association with the management record independently.

* For Debian-family Linux, supply UTF-8 tab-separated output from
  dpkg-query using the format below. Each line must end in LF. Include the
  architecture in baseline names, such as sample:amd64. Installed records
  count. Config-files and not-installed records are counted separately.
  Pending states and package errors reject the input.
* For Windows, use format `windows-dism` and a UTF-8 JSON array of
  PackageName and PackageState strings from a saved Get-WindowsPackage
  export. Use the full five-part CBS identity such as
  `Package_for_KB000001~31bf3856ad364e35~amd64~~1.0.1.2`.
  In the baseline the name precedes the last tilde and the version follows
  it. Match the exact case. Only Installed counts as installed. Staged,
  NotPresent and Superseded count separately. Pending and unsupported
  states reject the capture. This does not cover MSI or prove patch status.

```text
${Package}:${Architecture}\t${Version}\t${db:Status-Status}\t${db:Status-Eflag}\n
```

Each file is limited to 4 MiB and 10,000 package rows including exclusions.
At least one installed entry is required. The snapshot preserves format,
digest, counts, baseline comparison and coverage gaps. It omits package
rows. Store the supplied exports privately for drill-down and reassessment.

## Hosts and virtualization

Use a source-scoped machine ID, exact OS family (`linux` or `windows`),
release, and up to 10,000 installed name/version pairs. Include architecture
in package names when needed. Each optional approved baseline contains a
vendor advisory reference and up to 512 required name/version pairs.
Absence is a review item. Check backports, newer packages and supersedence
with the vendor before deciding applicability.

| Platform | Saved object under guest.object | Required identity |
|---|---|---|
| vmware | One vCenter REST vCenter VM list entry | vm equals id |
| nutanix | One Prism Central v3 VM entity | metadata.kind vm and metadata.uuid equals id |
| openshift_virtualization | kubevirt.io/v1 VirtualMachine | metadata.namespace present and metadata.uid equals id |
| physical | Omit object | Stable administrator-issued id |

Management data alone cannot establish guest OS, packages or patch status.
Obtain guest evidence independently. Bind source and ID to the guest before
packaging the record. No disk is mounted or guest command executed.

## AI inference

An `inference` item accepts optional boolean public, authentication and tls
fields. Supply accelerators as an array of model, driver and cuda strings
(up to 64 devices). Provide a saved CycloneDX JSON BOM in `cyclonedx`
(1.4 through 1.7, top-level components with unique bom-ref, name, version).
Include models as an array of name, format and sha256. Each optional embedded
statement must have in-toto Statement/v1 type, SLSA provenance/v1 predicate
type, nonempty predicate, and exactly one matching subject name and SHA-256.
The digest recorded for provenance is of the embedded JSON value. This is
a subject consistency check. Signature verification, predicate validation,
artifact measurement and driver or model safety require separate evidence.
The collection file accepts no model contents. Use the separate offline
verification step below to measure an inert local artifact.

### Offline model measurement

Start with one AI model entry in an inventory snapshot. Its name, format
and SHA-256 must already be present. Obtain the approved Ed25519 public
key and builder identifier independently of the evidence. Stage an
immutable regular file under a trusted parent. Keep the original evidence.

```sh
krino verify-model --snapshot inventory.json --asset gpu --model fixture \
  --artifact /private/model.bin --envelope /private/model.dsse.json \
  --key /trusted/builder.pem --builder https://builder.invalid/offline \
  --output measured.json
```

The narrow profile accepts a DSSE envelope up to 1 MiB, one signature,
canonical padded base64, application/vnd.in-toto+json and a canonical
Ed25519 public key in PEM SubjectPublicKeyInfo format. If supplied, keyid
must be lowercase hex SHA-256 of that public DER. The verifier authenticates
the exact DSSE pre-authentication encoding. It requires an in-toto v1
Statement, a SLSA v1 provenance predicate, buildDefinition with HTTPS
buildType and an externalParameters object, runDetails with the approved
HTTPS builder ID and one matching subject with only a SHA-256 digest.
These identifiers are compared locally. No URL is fetched. A previous
statement digest must match the signed payload exactly.

Only after those checks does the verifier stream up to 64 GiB from the
specified file. It never loads or deserializes models. It refuses conflicting
signature evidence, a second receipt or a changed measurement. The output
is a new unsigned snapshot reporting the producer's measurement, key,
envelope and builder identifier hashes. Its provenance digest binds the
payload. Reverify originals independently before trusting a receipt.
The command cannot establish builder integrity, artifact safety, SLSA
level, key revocation, GPU compatibility or vulnerability coverage.

These data projections use the existing Go standard library. No Falco agent,
vendor SDK, scanner, model runtime, benchmark content or database is shipped.
Vendor integrations and distribution still require lab and license review.

### Extracted disks and RPM inventory

The same pinned package file interface accepts two more Linux formats.
For `dpkg-status` supply the original regular status file extracted by
an administrator from a quiesced read-only image. Preserve the trailing
blank line. This bounded subset accepts installed or held packages and
counts residual config entries separately. Ambiguous fields and pending
states fail the import. Keep the parent disk digest, acquisition time,
partition and export digest together in the evidence archive. Krino does
not open, mount or execute the guest disk.

For `rpm-query` use a previously exported installed package list with
the RPM query format `%{NAME}:%{ARCH}\\t%{EPOCHNUM}:%{VERSION}-%{RELEASE}\\n`.
Include explicit zero epochs. Multiple kernel versions are distinct.
No vendor comparison or scriptlet execution occurs. The 4 MiB and
10,000-row limits apply to both formats.

### Inventory pages

Instead of `guest.object`, provide `guest.management_page` as one vCenter
REST array, Prism v3 response with entities, or kubevirt.io/v1
VirtualMachineList with typed items. Require exactly one matching machine
and at most 1,000 entries. Preserve the original page and acquisition
context privately. This check establishes membership on a supplied page.
Live access, pagination, completeness, the association to guest evidence
and freshness require independent confirmation.

### GPU exports

Instead of `accelerators`, supply `inference.gpu_export.nvidia_smi_csv`
as a JSON string containing newline-terminated UUID, name and driver_version
rows from the no-header, no-units CSV export. Use full GPU UUIDs. The
projection discards device identifiers after checking uniqueness. Optionally
include the parsed toolkit version.json object as `cuda_version_json`
inside `gpu_export`. Its cuda.version is reported separately. Runtime
evidence remains missing until independently measured. No GPU tool, CUDA
library or model code is loaded or distributed.

## Control evidence

To attach saved assessment records, run the following producer step once per
source. Use each new output as the next input. The SHA-256 of the exact
evidence file is recorded on every imported control. Protect and retain
original reports separately. Keep the target and evidence in the same tenant.

```sh
krino attach-evidence --snapshot enriched.json --asset guest \
  --format xccdf --input results.xml --output assessed.json
```

The exact asset ID must match the source identity. Each import handles one
target, up to 256 unique controls per asset, and 4 MiB per file. Duplicate
controls reject the entire update. XML directives, processing instructions
apart from the XML declaration, deep nesting and ambiguous outcomes fail.
Inputs are saved exports. The producer never opens links, invokes OpenSCAP,
evaluates OVAL definitions, or downloads content.

| Format | Supported input | Interpretation |
|---|---|---|
| xccdf | XCCDF 1.2 TestResult, alone or one in a Benchmark, with one target | Saved automated OpenSCAP rule outcomes. Overrides are rejected. Fixed, skipped, missing, error and other indeterminate outcomes remain inconclusive. |
| oval | OVAL 5 results with one system, primary_host_name and definition results | Preserve definition truth values for review. Their meaning depends on the definition class. |
| ckl | Unnamespaced legacy CHECKLIST with ASSET/HOST_NAME and one Vuln_Num per VULN | Treat Open and NotAFinding as manual fail and pass claims. Not_Reviewed and Not_Applicable are inconclusive. |
| oscal | OSCAL 1.x JSON assessment-results with one result and local observation references for every finding | Retain statement or objective ID and reported satisfaction for review. |
| poam | OSCAL 1.x JSON plan-of-action-and-milestones with local observation references per item | Record item UUID for follow-up. Presence says nothing about closure or authorization. |

For OSCAL, use a lowercase UUID asset ID matching the only component or
inventory-item subject in each observation. All linked observations must
be in the same document. Validate the source with the appropriate schema
and approved content before use. These projections do not perform full
schema or signature verification, prove that an approved scanner produced
the document, or establish regulatory compliance. Full exchanges, larger
baselines, independent reviews, full POA&M interchange and authorized content execution
remain outstanding. No third-party tool or control library is redistributed.

### Reviewer-bound XCCDF

Use a standalone XCCDF 1.2 TestResult with a single profile idref.
To enforce review of a particular CIS or DISA STIG assessment, add
`--benchmark CONTENT --approval SCOPE --approval-key TRUSTED.pem
--approval-signature SCOPE.sig` together to the xccdf command. Provision
the Ed25519 public key independently of the evidence. Use only content
licensed for the environment. The command streams up to 128 MiB of inert
benchmark bytes for digest verification. It never executes a benchmark.

A reviewer must check the content, report, target, selected rules,
profile and provenance before signing the exact UTF-8 JSON scope with
Ed25519. Supply a detached 64-byte signature. Required scope fields follow.

| Field | Requirement |
|---|---|
| schema | krino.benchmark-approval/v1 |
| framework | CIS or DISA STIG |
| asset, profile | Exact target and XCCDF profile idref |
| rules | 1 to 256 distinct approved rule IDs |
| snapshot_sha256, benchmark_sha256, results_sha256 | Lowercase SHA-256 of exact input files |
| valid_from, expires_at | UTC RFC 3339 approval window |

The importer rejects undeclared rules and emits missing evidence for
omitted ones. It retains a digest reference to the approval. Store the
signature and originals separately. Reverify on renewal. An unsigned
snapshot can assert a reference, so check the original approval before
relying on it. Existing generic XCCDF imports confer no content approval.

## Draft an OSCAL 1.1.3 plan of action and milestones

Use a reviewed snapshot with one chosen UUID inventory subject. Check the
producer and evidence separately. The hash binds the plan to the exact
snapshot bytes, including any final newline. It does not authenticate them.
Save a JSON input file using this shape, replacing the example values.

```json
{
  "schema": "krino.poam/v1",
  "system_id": "example",
  "asset": "550e8400-e29b-41d4-a716-446655440001",
  "snapshot_sha256": "<64 lowercase hexadecimal digits>",
  "actions": [{
    "uuid": "550e8400-e29b-41d4-a716-446655440002",
    "framework": "NIST SP 800-53",
    "control": "ac-2",
    "owner": "operations",
    "action": "Provide review records.",
    "due": "2027-01-01T00:00:00Z"
  }]
}
```

```sh
krino poam --snapshot evidence.json --plan actions.json --output draft.json
```

Use stable lowercase item UUIDs, short owner and system identifiers,
plain single-line action text and RFC 3339 deadlines at or after capture.
Preserve past due dates. The file must cover every eligible control for
the selected subject once, up to 256 items. Include missing evidence,
independent reviews, exceptions expired at export, failed or inconclusive
manual and automated results, unsatisfied OSCAL targets and unknown,
unevaluated or errored OVAL results. OVAL truth values alone cannot
establish pass or failure. Existing POA&M claims do not create new items.

Each risk stays open. An action is a recommendation. Its milestone identifies
the proposed owner in a namespaced property. Item UUIDs persist while new
exports receive new document, observation, risk and task UUIDs. Re-import
with `attach-evidence --format poam` records an item and document digest for
review. It does not apply the action, grant an exception or establish compliance.

For an offline interoperability check, obtain
[the NIST v1.1.3 POA&M schema](https://github.com/usnistgov/OSCAL/releases/download/v1.1.3/oscal_poam_schema.json)
separately. With Python jsonschema 4, Node.js with Unicode property support
and a trusted local binary, run
`python3 -B scripts/check_poam.py "$KRINO" "$SCHEMA"`. The test verifies
the pinned schema digest before offline validation. These development tools
are unnecessary for export. No schema or benchmark content is bundled.

## Independent Falco handoff

Use a separate alert stream, key and operator output directory from
uninterrupted baseline inventory. The optional alert stream requires a
nonempty report. Its absence cannot establish runtime coverage. There is no
automatic kernel sensor installation or host mount.

1. In the [operator policy](operator.md#signed-namespace-inventory), pin
   `falco_key_sha256` to the lowercase SHA-256 hex digest of the sensor
   Ed25519 public SPKI DER. The operator key must differ. Distribute
   identical approved policy bytes to exporter, operator and intake.
2. At the isolated exporter stage a regular owner-private JSON Lines file
   containing only Falco events for selected pods. Require UTC event times,
   rule, priority and the three Kubernetes output fields above. Enforce
   4 MiB per file, 64 KiB per line, 4,096 events and 1,000 pods. Duplicate
   rule, pod UID and instant combinations fail the batch. Retain the raw
   file in protected storage with a retention policy for sensitive data.
3. Run the following as an unprivileged exporter without access to the
   operator signing key, cluster credentials or database. Use a dedicated
   private directory and one writer. Transfer only the resulting proof
   through an authenticated channel to a private read-only mount.

```sh
set -eu
umask 077
tmp=$(mktemp /var/lib/krino-runtime/.proof.XXXXXXXX)
trap 'rm -f -- "$tmp"' EXIT
krino falco-export --policy /run/private/pods.json --key /run/private/sensor.pem \
  --input /run/private/events.jsonl >"$tmp"
mv "$tmp" /var/lib/krino-runtime/proof.json
```

4. Add `--falco-input /run/runtime/proof.json` to the operator handoff.
   The signed summary binds policy and source digests, window and per-UID
   counts. Both operator and intake verify it. Pod UIDs outside the
   selection reject the entire batch. Expiry follows the oldest event,
   subject to policy and renewal limits. Keep clocks synchronized and use
   short, nonoverlapping windows. Never sum counts across snapshots without
   checking the source digest and overlap. Output and rule text stay local.

Confirm lost-event alarms, separation of signing keys, sensor permission
boundaries, transport, clocks and delivery in the administrator lab.
Runtime records trigger review and cannot close any scanner gap.

### Local collection without guest code execution

Run `krino capture-dpkg --root "$MOUNT" --output "$INVENTORY"` as an
unprivileged Linux account on a quiescent authorized Debian guest or a
read-only snapshot with nodev, nosuid and noexec. Provision the mount
separately. The collector reads the fixed status path twice, requires an
empty updates directory and rejects symlinks, incomplete operations and
unstable data. It writes a new private file with installed package columns
only. Retain the printed digest with the independently observed guest ID
and collection time. Use format `dpkg-query` and that digest in the guest
record and pass the file to `attach-evidence --packages`. Collection alone
does not prove the guest identity or completeness of its vendor advisories.
Other package managers, raw disk mounting and remote execution are excluded.

Use `krino inventory-oci --input "$ARCHIVE" --manifest "$DIGEST" --output "$INVENTORY"`
on a verified Linux amd64 archive. Supply the independently approved OCI
**manifest** digest including the sha256 prefix. The supported layout is one
OCI 1.0.0 index entry, an untagged Docker manifest referring to the same
blobs in the same order, and 1–16 distinct raw or gzip USTAR layers.
Both the archive and the combined expanded layers must fit within 64 MiB.
Use regular files or directories, at most 32768 entries per layer.
Links, duplicate names, concatenated gzip streams and extra blobs are rejected.
Each stored size, digest and uncompressed diff ID must match. Whiteouts
hide lower-layer contents only. No files are extracted to the host. An incomplete inventory returns an error even
when written. The installation test compares the platform's linked Go
modules and standard library with its separately built CycloneDX inventory.
No application code runs. This inventory command does not claim a
vulnerability assessment.
