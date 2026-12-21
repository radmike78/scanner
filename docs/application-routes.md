# Review signed application tests

In **Project review** choose **Application · signed route checks**. Enter the approved plan SHA-256 from a trusted channel. Select `plan.json`, `observations.json` and `signature.txt`, confirm permission and choose **Compare results**. Open a difference for the expected status, observed status, audit evidence, recommended action and related guidance. **Scope and signature** lists categories without valid observations. Export review JSON for the decision record and retain the signed originals separately.

Only an analyst with access to the local project service can perform this review. The application owner runs approved in-process tests in an isolated, disposable test environment. The console never contacts a target, handles test credentials, executes user code or stores the inputs. A signature authenticates bytes against the supplied plan. Establish the observer’s identity independently.

## Prepare one approved run

1. The owner selects one disposable build and revision, reviews the test implementations, defines the expected responses and authorizes the exact case list. Use opaque test IDs, synthetic records and no customer traffic. Restrict network access in the isolated harness. Use a separate supervisor to enforce CPU, memory, process, storage and overall execution budgets.
2. Provide the observer's canonical Ed25519 public key in PEM with a trailing newline. Keep its private key outside the application environment. Replace the example fields below. Use lowercase 64-digit SHA-256, timestamps in RFC3339 and a validity window of at most 24 hours. Set `basis` to `lab` for observed tests or `synthetic` for fixtures. Send the exact plan digest from `sha256sum plan.json` separately.
3. The application test owner registers one callback per approved ID using [ObserveRoutes](../pkg/report/route_review.go). For a complete runnable in-memory handler example, run `go test ./pkg/report -run TestRouteAuthorization` and inspect [the test](../pkg/report/route_review_test.go). Supply the digest of the actual tested revision independently. A callback must honor context cancellation. Only return the final status and optional audit-event presence. Never return request data, identifiers or log messages. The harness admits no target URLs or request bodies in a plan.
4. Save the returned bytes as `observations.json`. Validate the hardware or sandbox identity, build and run on the observer host before signing. Follow the signing commands in [AI trials](ai-trials.md) using the separately approved **route** observer key. The schemas prevent exchanging the two types of receipt.

```json
{
  "schema":"krino.routes/v1",
  "basis":"lab",
  "application":"billing",
  "revision_sha256":"<independently measured build digest>",
  "observer_pem":"<observer public key>",
  "issued":"<start time>",
  "expires":"<expiry>",
  "cases":[
    {"id":"own","route":"orders","control":"normal","expected_status":200},
    {"id":"other","route":"orders","control":"ownership","expected_status":403,"require_audit":true}
  ]
}
```

Use labels like `orders`, never URLs. A route label must be a lowercase DNS label up to 63 characters. IDs must start with a letter or digit and may include periods, underscores and hyphens up to 64 ASCII characters. The recorder rejects missing or additional callbacks, runs 1–20 in plan order with at least 100 ms between tests, and stops after a two-second timeout. Cancellation of the parent context aborts the run. An isolated job supervisor must terminate uncooperative application code. No callback should outlive its completed test.

| Control | Expected HTTP statuses | Review scope |
|---|---|---|
| normal | 200, 201, 202, 204 | Required operation |
| authentication | 401, 403 | Identity requirement |
| ownership | 403, 404 | Record or tenant access boundary |
| role | 403, 404 | Operation permission |
| validation | 400, 415, 422 | Input acceptance policy |
| budget | 413, 429 | Resource policy using bounded test doubles |

Choose a single expected status per case. Use `require_audit` to require a corresponding audit event. Missing proof differs from a verified absence. The observation schema `krino.route-results/v1` includes `plan_sha256`, `revision_sha256` and ordered `results`. Each item contains `id`, `started`, `finished`, and either `status` with optional `audited`, or `failure` of `error` or `timeout`. A missing observation, error, timeout or unconfirmed required event cannot count as a matched check.

For API use, call [POST /local/project](project-review.md) with `kind` set to `routes`, `trial_pin` set to the trusted plan hash, the three files and matching hashes. Omit package edits and deployment options. The review can be repeated while the plan remains current.

This is a narrow comparison of observed application test outcomes. Matching HTTP status alone cannot confirm response contents, effective identity, absence of side effects or security. Assess [sanitized headers](application-headers.md), [configuration](workload-posture.md) and dependency findings separately. OWASP mappings name related risks. No complete application or API certification is issued.

## Associate the tested build with a running Pod

An authorized lab test can include the [deployment scope](ai-trials.md#compare-a-running-container).
Use `report.ObserveDeployedRoutes(ctx, policy, pin, revision, tests, observed)`
with a separately observed `report.DeploymentScope`. A mismatch stops execution
before any callbacks run. Sign the resulting bytes as usual. In Project review,
optionally select the pinned reader for a fresh inventory comparison within
five minutes of the first callback. Keep the application test results separate
from this later container identity check. Neither establishes that a particular
network request reached the application. Offline review never requests inventory.
