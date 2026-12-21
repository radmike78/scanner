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
| properties | 400, 403, 422 | Field access policy for a disposable record · OWASP API3:2023 |
| workflow | 403, 409, 429 | Allowed business transitions and operation budgets · OWASP API6:2023 |
| upstream | 502, 503, 504 | Safe handling of an unavailable local dependency double · OWASP API10:2023 |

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

## Connect an existing application test suite offline

Use [krino-routes](../cmd/krino-routes/main.go) with application-owned CI reporters in any language. One isolated job can report multiple approved test implementations against the same application revision. Krino exchanges only local status messages over private pipes. It does not load application code, run commands, accept URLs or make requests. The owner is responsible for measuring the test binaries, selecting the approved in-process checks, ensuring isolation, honoring cancellation and enforcing a hard resource limit outside Krino. Use disposable records and no production credentials.

With the repository's Go toolchain and dependencies already installed, build and check the recorder offline.

```sh
GOPROXY=off go build -trimpath -o krino-routes ./cmd/krino-routes
GOPROXY=off go test -race ./cmd/krino-routes ./pkg/report -run Route
```

1. Prepare the same plan as above with schema `krino.routes/v2` and an additional top-level `implementations` object mapping **each** case ID to the lowercase SHA-256 of its approved test implementation. Two IDs may use the same artifact. Use a different plan if the application revision, approved harnesses or deployment changes. Record the plan's SHA-256 out of band. The Go callback interface without implementation measurements continues to use v1.
2. Run `./krino-routes -plan-sha256 "$APPROVED_PLAN_SHA256"` as a separate, unprivileged CI step with private pipes. All messages are one line ending in LF. Flush each message. On stdin send the standard padded base64 of the exact plan file, including any final newline in the original bytes. For the second line send compact UTF-8 JSON like the following. Substitute measured values from CI, never values copied out of the expected plan. Include the independently observed `deployment` object only if the plan requires one.

```json
{"schema":"krino.route-ci/v1","application":"billing","revision_sha256":"<actual build SHA-256>","implementations":{"own":"<suite A SHA-256>","other":"<suite B SHA-256>"}}
```

3. For each line like `{"id":"other","nonce":"<fresh value>"}` received on stdout, correlate the exact ID with the pre-registered local reporter. Accept only that reporter’s current observation. Return a single response line within two seconds containing the same ID and nonce, the measured implementation digest, an HTTP status and optional audit-event presence.

```json
{"id":"other","nonce":"<echo exactly>","implementation_sha256":"<suite B SHA-256>","status":403,"audited":true}
```

4. If the observation failed, replace both `status` and `audited` with `"failure":"error"`. Omit `audited` when unobserved. Never send logs, headers, request data, customer identifiers or tokens. Each reply may contain at most 1,024 bytes. Bad scope, replayed replies, malformed input, unknown fields, interrupted input and cancellation abort the run. Never sign output from a command with a nonzero exit. The first timeout ends the case sequence and leaves later checks missing. The command exits after a single session and has a 55-second deadline including startup and pipe I/O.
5. On success save the last line, with schema `krino.route-results/v2`, without reformatting. Sign those exact bytes outside the test job as above and use the same **Application · signed route checks** console. Each case includes the approved implementation digest in its details and JSON export. A successful command means a receipt was produced. The observer must still check the results for errors, unconfirmed audit events, missing cases and mismatches.

The [pipe integration test](../cmd/krino-routes/main_test.go) includes two owner reporters, disposable signing and negative cases. Embedded supervisors can use [ObserveRouteCI](../pkg/report/route_ci.go) with dedicated channels instead of pipes. The nonce limits stale reply reuse within this protocol. Neither the nonce nor an implementation digest proves which application code really ran. The observer must establish that independently.

### Python test clients

An owner can use [route_reporter.py](../scripts/route_reporter.py) inside
the isolated test job. Construct one session per run with the measured
bytes of each approved reporter and a fixed callable returning a status and
optional audit marker. For example, given existing owner tests and their
verified implementation artifacts, use

```python
from route_reporter import Session, wsgi, asgi

session = Session({
    "own": (own_bytes, lambda: (wsgi(run_wsgi_test()), None)),
    "other": (other_bytes, lambda: (asgi(capture_asgi_send_events()), saw_audit_event())),
})
inventory["implementations"] = session.inventory()
```

Follow the pipe protocol above. For each challenge write
`session.reply(line_with_lf)` and flush. Abort on invalid frames. The
WSGI adapter reads a completed test response's integer status_code. ASGI
requires start and a final body in at most 256 events, without trailers.
The harness owns deadlines, cancellation and test isolation. No application
address, headers, bodies, exception text or dynamic imports cross the pipe.
This integration measures the selected cases only.
