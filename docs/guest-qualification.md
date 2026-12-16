# Independent guest qualification

Use a private Linux lab. Build both CLIs with the pinned Go toolchain from
the repository root. The offline verifier has no network client, signing key,
database login or production action.

```sh
umask 077
go build -trimpath -o ./krino ./cmd/krino
go build -trimpath -o ./krino-platform ./cmd/krino-platform
go test ./internal/automation ./cmd/krino ./cmd/krino-platform
python3 -IB -m unittest scripts.test_guest
```

For the public acceptance cases use an unprivileged amd64 Linux account
with rootless Podman, enforced cgroup v2 controls, 2 CPUs, 4 GiB spare memory,
12 GiB free storage, Bash, curl, Python 3 and Go. Permit build access to
the official Docker Hub Python image, PyPI and the Debian and Ubuntu
archives. Runtime uses no network. Run separately.

```sh
bash deploy/automation/guest/smoke.sh debian
bash deploy/automation/guest/smoke.sh ubuntu
```

Each uses a **test-only** signed authorization, a pinned public cloud disk,
kernel, initrd and single binary package. The builder checks the signed APT
index, payload and deliberately corrupted inputs. The signed catalog selects
`"application":{"name":"orders/v1","expected":1,"max_ms":20000}`.
The guest runs an unprivileged loopback HTTP service, checks 401 and 403,
writes one SQLite order, checks integrity and count, restarts the journal
service, checks the updated overlay across reboot and repeats on a fresh
copy of the original disk. A passing job requires a complete guest receipt
and rejection of permit replay. An unavailable pin requires reviewed input
rotation. Never substitute a newer file under the same pin.

## Review observations

For a production-shaped **laboratory** request follow the [operator guide](../deploy/automation/guest/README.md).
Keep files owner-only (0600) and directories 0700. Use a separate
administrator-selected directory per tenant. A private provider log in
Runner's JSON response format can be inspected without a signer.

```sh
./krino qualify-guest --observations lab.json --format dashboard >held.html
python3 -IB scripts/test_qualification_browser.py held.html "$PRIVATE_SCREENSHOTS"
```

Expect a nonzero exit and a held page for observations alone. The browser test
requires Python Playwright and Chromium at /usr/bin/chromium. Use the page
only if the command wrote a complete document. An invalid signed packet
returns an error without a verdict. Never use an earlier output on error.

## Independent evidence contract

1. An approver controls the scope and authorizes the permit. Retain
   inventory.json, permit.json, permit.sig, snapshot.json, snapshot.sig,
   producer.pem and coverage.json from the worker state, outside its nonce
   ledger. Preserve the original catalog and vendor metadata separately.
   Archive the exact Krino command receipt as receipt.json. A dedicated
   execution recorder signs the unmodified receipt outside the worker.
   Provide receipt.pub and receipt.bundle. The recorder cannot sign validation.
2. The test authority independently approves a private profile **outside**
   the incoming directory. Use the [profile template](../deploy/automation/guest/qualification.example.json).
   Replace every placeholder. Pins are lower-case SHA-256 of exact file bytes,
   or of DER SubjectPublicKeyInfo for the two distinct P-256 signing keys.
   Executor and assessor must have separate accounts and key custody.
   The assessor must independently establish the guest-to-workload mapping.
   Each category is required in every phase. Add uniquely named application
   tests with an exact expected string and absolute latency limit. The
   performance category also compares candidate and recovery times against
   baseline. Profiles contain no commands, destinations or secrets.
3. A reviewer validates the archived vendor notice, distribution, package
   stream, affected range, exact corrected version and backport status.
   Pin the resulting vendor.json with fields `cve`, `reference`, `package_scope`
   (same as the approved campaign), `component`, `affected_version`,
   `candidate_version`, `fix_path`, `result` (fixed, mitigated or unknown),
   `issued_at` and `expires_at` (RFC3339). The decision must predate the run
   and still be valid. This is reviewed applicability evidence. Krino does
   not retrieve or independently interpret arbitrary vendor pages.
4. A separate assessment producer supplies scan.pem (Ed25519) and a
   pinned krino.coverage/v1 policy in scan-coverage.json for one host, with
   identical required engines, versions, lineage and feeds in every phase.
   Retain the exact complete originals as report-&lt;source_sha256&gt; (4 MiB
   each). Each observation needs its correct installed version, package
   scope and explicit disposition. The producer is responsible for faithful
   normalization and ensuring originals cover the corresponding boot.
5. For each prefix **before**, **candidate**, **recovery**, collect these
   files independently during the corresponding guest boot. Preserve the
   original acquisition times. Never backdate or relabel evidence.

| Suffix | Contents |
|---|---|
| .snapshot and .sig | Existing krino.snapshot/v1 JSON (4 MiB) and raw Ed25519 signature. Capture times must increase inside the receipt interval. Each original report digest must be unique. |
| .inventory | Exact sorted OS rows from guest.py (4 MiB). For APT use binary:Package, Version and db:Status-Abbrev, strip outer whitespace before sorting lines, join with LF and no final newline. For RPM use name, epoch-version-release and architecture. |
| .syft.json | Syft 1.57.2 native JSON schema 16.1.13 from the same package database (16 MiB). One installed OS package per name, no missing or extra versions. Unsupported multiarch or mixed ecosystems fail closed. |
| .configuration and .controls | Original login.defs bytes and a stable independent security-control export, each up to 1 MiB. This profile permits no drift. |
| .tests.json | Independent boot identifier and results, e.g. `{"boot":"<boot UUID>","tests":{"orders":{"value":"ok","status":"passed","ms":120}}}`. Supply every declared test and retain raw test logs. |

For an approved offline Debian filesystem snapshot under a private directory,
use the pinned Syft binary with update checks disabled in the network-isolated
reader. Repeat for each separately acquired phase.

```sh
SYFT_CHECK_FOR_APP_UPDATE=false syft scan "dir:$ROOT" --override-default-catalogers dpkg-db-cataloger -o "syft-json=$PACKET/$PHASE.syft.json"
```

On the two **separate** recording and reviewing stations, use the approved
offline Cosign signing configuration. Copy the corresponding public keys as
receipt.pub and qualification.pub. Keep private keys off both the guest and
assessment workers. Sign only after inspection, including failures.

```sh
cosign sign-blob --key "$RECORDER_KEY" --signing-config "$OFFLINE_CONFIG" --bundle "$PACKET/receipt.bundle" --yes "$PACKET/receipt.json"
# Independent assessor station
./krino qualify-guest --evidence "$PACKET" --profile "$PROFILE" --prepare >"$PACKET/qualification.json"
# Inspect the unsigned measurements and every corresponding original first.
cosign sign-blob --key "$ASSESSOR_KEY" --signing-config "$OFFLINE_CONFIG" --bundle "$PACKET/qualification.bundle" --yes "$PACKET/qualification.json"
./krino qualify-guest --evidence "$PACKET" --profile "$PROFILE" --format dashboard >assurance.html
```

The signed manifest covers phase digests, test measurements, profile and
receipt. The permit binds the approval, scope and plan. Reverification
checks signatures, timing (at most 24 hours from start), vendor scope,
package delta, configuration, controls and expectations. Only explicit
affected → fixed → affected with matching coverage and vendor support
qualifies the target. Absence, a mitigation, conflicting observations,
a new risk or missing tests block readiness. Readiness means **human
review only**. It cannot close a fleet item or authorize deployment.

To attach a verified report to the existing PostgreSQL fleet export use
`software-fleet-report --dashboard --trial-dir "$PACKET" --qualification-profile "$PROFILE"`
with the usual fleet plan, reader and fleet authority arguments. Omit
--trial-key-sha256 in this mode. Only a current, uniquely matching open
campaign may display the result. The private packet remains external to
PostgreSQL. Regenerate the export to refresh the verdict.

## Engineering handoff

The worker provides aggregate hashes and guest-side observations. It
does not automatically export three disks to another trust domain.
The independent lab must provide phase captures, service-specific probes,
a reviewed vendor mapping and fresh signed security reassessments. The
standalone verifier consumes those inputs. It cannot establish operator
independence solely from different key fingerprints. Verify custody, scope,
freshness and source-to-snapshot mapping separately. No live four-engine
rescan, continuous progress service, independent recovery certification
or production deployment is implied. For EL9 obtain an authorized
standalone amd64 cloud disk of at most 8 GiB virtual size, approved BaseOS
mirror, vendor signing key, fixed RPM, exact advisory, kernel, initrd, UUID,
and any required subscriptions. Run both a success and a controlled failure
with a fresh permit each. Archive signed evidence privately. Keep all
[external gates](administrator-acceptance.md) open until owner review.
