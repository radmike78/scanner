# Review signed AI test results

Open **Project review → AI · signed test results** as a local analyst. Paste
the SHA-256 issued by the plan owner through a trusted channel. Choose the
three files below together, confirm authorization and select **Compare results**.
Keep prompts, responses, weights, private keys, credentials and customer names
out of these files. The console highlights differences first. Expand matching
checks and the signing scope as needed. Save the comparison as JSON.

This is an offline review of authorized observations. It never loads a model,
contacts an endpoint, probes an application, authorizes a change or records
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
