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
No model contents are accepted or deserialized.

These data projections use the existing Go standard library. No Falco agent,
vendor SDK, scanner, model runtime, benchmark content or database is shipped.
Vendor integrations and distribution still require lab and license review.
