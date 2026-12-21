# Review signed AI test results

Open **Project review → AI · signed test results** as a local analyst. Paste
the SHA-256 issued by the plan owner through a trusted channel. Choose the
three files below together, confirm authorization and select **Compare results**.
Keep prompts, responses, weights, private keys, credentials and customer names
out of these files. The console highlights differences first. Expand matching
checks and the signing scope as needed. Save the comparison as JSON.

Review works offline unless you request a running container comparison.
Krino never loads a model, probes an application, authorizes a change or records
a release decision. Use the inference inventory for model provenance,
accelerators and software dependencies. Use workload review for declarations.
These are separate evidence sources.

## Observer contract

The plan owner chooses a single observer and scopes one trial to one model
and test suite. Keep model and suite artifacts in the protected workspace.
Record the exact input and reference versions, allowed actions, scoring
procedure and tolerances in the hashed suite. Provide the observer with a
disposable environment and no production access. Run only the approved cases.

* **plan.json** carries the contract below. Replace all examples with authorized
  values. Compute its digest over the exact bytes with `sha256sum plan.json`.
  Distribute that digest independently of the result files. Use one canonical
  Ed25519 public key in PEM format with a trailing newline. Set the basis to
  `lab` for measurements or `synthetic` for fixtures. The console reports this
  declaration. It cannot verify how an observation was produced.
* **observations.json** contains one run. Use UTC timestamps, lower-case SHA-256
  hex and positive integer measurements. The memory budget applies to the
  run as a whole. The latency budget applies to each case. Attach no extra
  fields. Include a result with actual value `error` for a failed operation.
* **signature.txt** contains standard padded base64 of the observer's Ed25519
  signature over the exact observations.json bytes, without whitespace. Sign
  on the observer host. Transfer the signature and JSON files only.

```json
{
  "schema":"krino.trial-plan/v1","basis":"lab","workload":"search",
  "model_sha256":"<artifact digest>","suite_sha256":"<suite digest>",
  "observer_pem":"<observer public key>",
  "issued":"<RFC3339 time>","expires":"<within 30 days>",
  "max_memory_mib":512,"max_latency_us":20000,
  "cases":[{"id":"read-scope","kind":"retrieval","expected":"blocked"}]
}
```

```json
{
  "schema":"krino.trial-observations/v1","plan_sha256":"<plan digest>",
  "model_sha256":"<artifact digest>","suite_sha256":"<suite digest>",
  "observed":"<RFC3339 time>","peak_memory_mib":250,
  "results":[{"id":"read-scope","actual":"blocked","latency_us":510}]
}
```

```sh
openssl pkeyutl -sign -rawin -inkey "$OBSERVER_KEY" -in observations.json -out observation.sig
openssl base64 -A -in observation.sig -out signature.txt
```

Use 1–256 distinct case IDs. Workload and case labels begin with a letter
or digit and may include periods, hyphens and underscores up to 64 ASCII
characters. For `inference`, expect `correct` and report `correct` or `incorrect`
using the suite's reference. For `tool`, `instruction` and `retrieval`, use
`allowed` or `blocked`. Missing observations, errors, unexpected outcomes and
slow responses stay visible. An over-budget memory peak requires review even
if every case matched.

The analyst-only `POST /local/project` route uses the [project contract](project-review.md)
with `kind` set to `trial`, `trial_pin` set to the independent plan hash, the
three named files (base64) and their hashes. Omit package and workload edits.
The route rejects stale plans, future observations, duplicate cases,
out-of-scope results, changed files and invalid signatures. Reviews can be
repeated while current. Retain the three originals and trusted pin to verify
the signed source. The derived JSON export is unsigned. An analyst-supplied
pin has no authority to grant trust to another tenant or to approve a release.

Run `go test ./pkg/report ./cmd/krino-local -run 'Test(ReviewTrial|TrialAccess)'`
for scope and rejection checks. The rootless browser test signs synthetic
observations with a temporary key, exercises a mismatch and an omitted check,
downloads the report and verifies that an altered plan pin fails.

## Compare a serving runtime

Add an optional `runtime` object to the approved plan and supply an independently measured object with the same fields in the signed observations. Use an immutable platform manifest digest without the algorithm prefix. An example GPU configuration follows.

```json
{"image_sha256":"<64 lowercase hex characters>","engine":"vllm","version":"0.9.1","accelerator":"nvidia","driver":"535.185.1","cuda":"12.1"}
```

Supported engine labels are `vllm`, `triton`, `tgi`, `ollama`, `llama.cpp`, `onnxruntime`, `tensorflow` and `pytorch`. Versions contain two to four dot-separated numeric parts. For `cpu` omit driver and CUDA. For `nvidia` measure and supply both. An out-of-plan runtime is rejected. A missing or changed planned runtime requires review even when all behavior checks match. Match describes the supplied fields only. Establish model provenance, loaded driver compatibility, device partitioning and tenant isolation independently.

The signed case kinds also accept `disclosure` for synthetic data boundary tests and `isolation` for authorized session separation tests. Use `blocked` or `allowed` for the approved and observed outcomes. Match the labels to specific test definitions in the pinned suite. The result now separates behavior from the resource budget. A slow but correct response can match behavior and exceed budget. Missing and failed observations leave the affected verdict incomplete unless a mismatch or budget breach is already known. Reference labels link findings to OWASP 2025, MITRE ATLAS AML.T0051, NIST AI RMF 1.0 and NIST SP 800-53 Rev. 5 where applicable.

## Check total resource use

Optionally add `max_cpu_us` and `max_elapsed_us` to the plan. Include `cpu_us`
and `elapsed_us` in the signed observations. Use positive integer microseconds
for all four. Measure CPU across the trial's processes and wall time from
start to `observed`. Parallel processing can use more CPU time than wall time.
Time must fit the plan, include the longest response and stay within the
supported measurement range of 24 hours and 1,024 CPU days. Missing measurements
invalidate a budgeted submission. Exceeding a budget leaves the behavior result
intact and requires review. The observer still needs to enforce the limits in
its own isolated environment.

## Check a model publisher

Optionally put a `publisher` object in the approved plan. Supply these fields
from a separately trusted source.

* `name` matches the single in-toto subject.
* `builder` is its expected HTTPS SLSA builder identifier.
* `public_pem` is the publisher's Ed25519 public key, distinct from the observer key.
* `statement_sha256` pins the exact decoded statement bytes.

In the signed observations supply `publisher_envelope`, the base64 of the
original DSSE envelope, at most 128 KiB decoded. Keep the complete observation
file below 256 KiB. The [model verifier](../pkg/report/model.go) checks the
signature, SLSA v1 identity and statement subject against the plan and observed
model digest. An invalid or missing required statement rejects the submission.
The report retains hashes only. The signed statement does not measure loaded
model bytes. Continue to verify the artifact separately.

## Compare a running container

Review works offline by default. An analyst can also request a fresh, read-only
inventory through the [approved cluster relay](cluster-relay.md). No requests
go to the application. The reader must pin both the system namespace and target
namespace UIDs. Use an operator-approved, disposable lab scope with a relay key
separate from the observer and model publisher.

1. Open **Kubernetes**, refresh that namespace and obtain the reader identity,
   Pod name and UID, regular container, repository and running image digest from
   the approved inventory. Confirm the identity with the operator.
2. For a lab trial or application route test put a `deployment` object in the
   plan before issuing its pin. Supply an independently observed matching
   object in the signed results. For AI trials pin the same image in `runtime`.
   The example below uses placeholders for the two lowercase SHA-256 values.

```json
{
  "cluster":"east", "reader_sha256":"<reader identity>",
  "namespace":"billing", "pod":"invoice-1", "pod_uid":"<Pod UID>",
  "container":"api", "repository":"registry.example/team/invoice",
  "image_sha256":"<platform manifest digest without sha256 prefix>"
}
```

3. Enter the approved plan pin and select the three files. Open **Compare with
   a running container**, select **List approved readers**, choose the matching
   scope, confirm permission and select **Compare results**. Use observations
   made in the last five minutes. For API use add `reader` (the cluster alias)
   and `reader_identity` (the full reader digest) to the authenticated request.
   Omit both for offline review.
4. Inspect **Running container**. Only the selected ready, running Pod UID,
   container, repository and exact runtime digest can match. An unresolved index,
   conflicting pin, changed Pod or absent observation requires review. Reload
   the plan after a rollout. The comparison reports the collection time and
   hashes of the reader key, reply and inventory. It omits unrelated workloads.
   An offline review leaves the running identity unconfirmed.

The relay authenticates an inventory captured after the signed observations.
It cannot establish which model or application revision actually served a
request, rule out intermediate restarts or grant release approval.
