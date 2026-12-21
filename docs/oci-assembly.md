# Assemble an offline application image

The isolated [trial worker](application-trials.md) can package an approved Python, Node.js or Java project into a **held OCI candidate**. The original image and application sources remain unchanged. Assembly makes no network requests and never runs the application, package hooks or image commands. It grants no publication, testing or deployment rights.

For a separate OS update that retains existing application layers, see [base replacement](image-only.md).

## Authorize one construction

1. Follow the [reviewed project procedure](project-resolve.md). Record independent approval of the complete dependency job, source revision, application entry, base publisher, supported version, platform and permitted recipients. Keep signing keys, credentials and unrelated source files out of both archives. Check package origins, signatures, licenses and runtime compatibility independently.
2. Obtain a private, single-platform OCI runtime tar and the corresponding **manifest** digest from trusted records. Keep both pins. The archived runtime SHA-256 covers the exact transfer bytes. The platform manifest digest covers the config and layer descriptors. A tag, image configuration ID or index digest cannot substitute for that manifest.
3. Bind the reviewed inputs to the separate construction approval. The worker uses `approved-project/source.tar`, `runtime.tar` and `build.json` alongside the job. Use the worker's read-only, owner-private staging rules. Pin the exact build JSON externally. Keep the candidate directory private and persistent across restarts so the same scope cannot be consumed twice. The console should receive the scope and receipt only.
4. Request and approve construction separately from dependency resolution. Inspect the resulting signed worker record before using any archive. A failed or cancelled attempt supplies no candidate for use. Preserve the reservation and quarantine any incomplete files.

| Field in build.json | Required value |
|---|---|
| schema | `krino.build/v1` |
| job_sha256, source_sha256, runtime_sha256 | Lowercase SHA-256 hex of each exact byte stream |
| base_manifest | Trusted platform digest with `sha256:` prefix |
| entry | Logical Python or Node source entry, or the reviewed fully qualified Java main class |
| nonce | Fresh 32-byte random value encoded as 64 lowercase hex characters |
| expires | UTC RFC 3339 timestamp no later than project expiry |

Use a separate non-root worker for each tenant and authorized job. Enforce network isolation, read-only inputs, disk quotas, memory and CPU ceilings, and an external timeout. Assembly runs in memory. Budget for the original runtime, validated files, generated application layer, finished archive, inventories and temporary buffers. The archive limits alone do not cap total memory.

## Runtime requirements

| Project | Fixed executable | Argument example |
|---|---|---|
| Python | `/usr/local/bin/python3` | `src/app.py` |
| Node.js | `/usr/local/bin/node` | `index.js` |
| Java | `/usr/bin/java` | `-jar application.jar` |

The interpreter path must be a nonempty regular file on a layered runtime. The assembly check verifies the path and ownership, **not executability or compatibility**. Python accepts .py entries, Node accepts .js, .mjs or .cjs and Java uses the generated executable JAR. Each entry must exist in the supplied file map. There are no arbitrary arguments, shell strings or inherited container commands.

The output uses UID and GID **65532**, working directory **/opt/krino-app** and a fixed PATH of `/usr/local/bin:/usr/bin:/bin`. Python additionally sets `PYTHONPATH=/opt/krino-app` and `PYTHONDONTWRITEBYTECODE=1`. Runtime history, users, volumes, labels, environment and startup settings are discarded. Use a purpose-built slim runtime compatible with these settings. Review embedded base files separately, since base layer bytes remain unchanged.

- Supported platforms are linux/amd64, linux/arm64 and linux/arm64/v8. Use a single-descriptor OCI index and a pinned OCI image manifest. Each layout and layer uses USTAR. Layers can be raw tar or gzip. The default ceilings are 64 MiB per archive, 64 MiB total expanded layer bytes, 256 KiB per metadata member and 16 layers including the new layer.
- The entire base must be free of links, special files, whiteouts and existing entries at or below the application directory. Unsafe runtime ancestry or a writable or set-ID interpreter stops construction. Many general-purpose images contain symlinks and are outside this profile. Never rewrite a signed base to force acceptance.
- A zero-layer scratch manifest is accepted for **static packaging fixtures only**. It has no interpreter. Non-executable runtime markers also qualify only as static tests. No assembled image is automatically runnable.
- Supply up to 2,048 approved files, 16 MiB each and 24 MiB combined. Use relative ASCII paths up to 200 bytes and 24 components, each at most 90 bytes. USTAR field limits also apply. The layer includes at most 4,096 application directories. Hidden components, file and directory aliases, case collisions, traversal and selected credential or startup-hook filenames are rejected. These checks cannot detect arbitrary secrets or inspect nested archives.

## Verify held output

`internal/rebuild.Assemble` accepts immutable runtime bytes, the independent manifest pin, validated regular-file bytes and the fixed startup vector. It preserves base layer order and digests, appends a deterministic uncompressed application layer and checks the final archive with the same offline OCI reader used for assessment. Generated directories are root-owned mode 0555 and files are root-owned mode 0444. This protects the application tree from the configured user. It does not make all inherited filesystem paths read-only.

On a protected workstation match the worker identity to its independently retained fingerprint. Verify the signed receipt and its construction scope, approval ticket, runtime, source, dependency solution, file inventory, application layer and candidate manifest. Treat verification failures as a hold. Recheck the private files before downstream review.

```sh
set -eu
umask 077
cd "$PRIVATE_CANDIDATE"
printf '%s  held.tar\n' "$APPROVED_ARCHIVE_SHA256" | sha256sum --check
printf '%s  inventory.json\n' "$APPROVED_INVENTORY_SHA256" | sha256sum --check
printf '%s  resolution.json\n' "$APPROVED_RESOLUTION_SHA256" | sha256sum --check
"$KRINO/bin/krino" inventory-oci --input held.tar --manifest "$CANDIDATE_MANIFEST" \
  --platform "$PLATFORM" --output "$PRIVATE_RESULTS/candidate.json"
```

A partial inventory can return a nonzero status and still write a report. Preserve coverage gaps. A file inventory hash is distinct from an independent SBOM. Compare the actual installed graph, original and candidate findings and test application behavior, restart, failure handling and recovery under separate authorization. A local exercise key cannot establish independent security closure.

## Development checks

Run `go test -race -count=1 ./internal/rebuild -run '^TestOCI'`. Tests cover archive readback, deterministic output, content and startup binding, untouched base layers, runtime isolation and refused inputs. They use inert bytes and do not measure application or vulnerability outcomes.

## Check a one-shot application offline

Use this optional check only on a disposable, non-production Linux amd64 worker. It executes reviewed application code. A build approval does not grant execution permission. Never use a shared developer machine, mount personal data, reuse an operator across tenants or put secrets into test output. Keep the original and held image private. The web server never runs either image.

1. Use **Campaigns** to compare the signed build record with the original and candidate Syft inventories. Open **Check application behavior offline**. Enter the lowercase SHA-256 of each expected standard output, including the final newline if present. Use an independently specified test response. For example, use `printf '%s\n' 'order total 42' | sha256sum` for a program expected to print that line. Do not use secrets or sensitive identifiers.
2. **Save test request** creates a 30-minute request for the displayed image pair. Transfer it to the designated test operator. The operator must separately authenticate the original manifest and build observer fingerprint, review the complete program, runtime, inputs, expected outputs and trial of the original twice, and explicitly approve the exact request SHA-256. Keep this decision in the change record. An automatically computed digest from an incoming file does not establish approval.
3. On a dedicated offline worker use a non-root account, Python 3.11+, OpenSSL 3, libseccomp 2.5+, bubblewrap 0.8+ with unprivileged user namespaces and a private persistent ledger. Reserve 2 CPUs, 2 GiB memory and at least 512 MiB of private temporary space. Use a supervisor with hard memory, task and time limits. Keep the same ledger across upgrades. Create it once with `install -d -m 0700 "$HOME/krino-checks"`. Run from the matching trusted source revision with the two fingerprints obtained separately.

```sh
./quickstart.sh check-build --request transaction.json --approval "$APPROVED_SHA256" \
  --record record.json --worker-pin "$BUILD_OBSERVER" \
  --original original.tar --candidate held.tar --ledger "$HOME/krino-checks"
```

The operator receives the state, single-use request ID and temporary signer fingerprint. Return `$HOME/krino-checks/ID/result.json` with the fingerprint via a separate trusted channel. Keep the request, decision and result together. An interrupted check consumes its reservation. A new run needs new authorization. Never clear the ledger to retry.

4. Under **Review a signed run** select the saved request, signed result and trusted test fingerprint. Choose **Verify test result**. Save the comparison again to retain this proof. The paired findings JSON also carries the proof if attached before opening the scan. An expired execution request can still be checked as historical evidence.

Both archives must have the same immutable base, working directory, runtime and approved entrypoint. This check accepts only the builder's uncompressed two-layer profile with ordinary USTAR files, at most 64 MiB per archive and 8,192 records per layer. Each start has a fresh read-only root, no host credentials, network, writable volume or child processes, a 1 GiB address space limit, six CPU seconds, twelve elapsed seconds and at most 4 KiB of nonempty output. The input programs must exit on their own. Long-running servers, JVMs requiring larger reservations, native modules needing extra system mounts and arbitrary test scripts are outside this profile.

A failing baseline blocks the trial. A failed candidate skips its second start and triggers a fresh run of the original. Any later failure requires quarantine. Exit 2 indicates a blocked or quarantined trial. Exit 1 indicates refusal or incomplete evidence. Exit 0 means four matching responses and a held candidate. The test records no raw output. The test operator's ephemeral signature authenticates a local observation only. The result neither changes the builder's storage state nor authorizes deployment or live recovery. A fresh original run cannot establish restoration of customer data or independent vulnerability closure.

## Exercise state across process restarts

For a line-oriented application use the separate **Check state across restarts** option. This requires a build that names the approved original manifest. The operator must authorize both running the application and importing its test checkpoints. Only use disposable, non-sensitive data. Choose a workload that reads one line, writes one reply with a final LF, flushes after each reply and exits cleanly at end of input. Its export command must return a single line that the same application accepts as a restore request. Arbitrary servers, customer data stores and filesystem snapshots are outside this check.

First compare the inventories as above. Open **Check application behavior offline → Check state across restarts**. Enter two to four expected replies per phase. Each input and reply must be 1–512 printable ASCII characters. Leave out the final newline. Place each message on its own line and preserve any significant spaces. The browser adds an LF to every line before hashing. Use independently approved results. Never paste keys or personal data.

For example, a controlled counter accepts `add`, `save` and `restore=N`. For this example the original adds one and the candidate adds two. This change is deliberate to distinguish the processes. A real regression exercise should use the application's intended behavior.

| Phase | Inputs to type, in order | Expected replies, in order |
|---|---|---|
| Original | `add` then `save` | `1` then `restore=1` |
| Candidate | `add` then `save` | `1`, `3`, `restore=3` |
| Fresh candidate start | `save` | `3` then `restore=3` |
| Recovered original | `save` | `1` then `restore=1` |

The last line from each successful process is its checkpoint. The next process receives the corresponding **actual verified bytes** as its first input. Do not type a restore command. Include the application's response to that automatic input. For the restart, expect the final candidate checkpoint again. For recovery, expect the original checkpoint again. The worker never substitutes the candidate's output for the original's recovery point.

1. Choose **Save private test plan**, then **Save state test request**. The private file contains plaintext inputs and response hashes. The request binds that file, every input and response digest, both images, the signed build record and a one-time approval nonce. Changing an input requires saving the two files again. Keep the plan private. Even hashes of predictable responses can reveal information.
2. Give both files to the authorized test operator. Obtain the approval digest and trusted worker fingerprint separately. Review the exact application, test inputs, results and permitted recovery scope before running on the isolated host.
3. Run the following command with the same prerequisites as the one-shot test.

```sh
./quickstart.sh check-build --request transaction.json --session-plan session-plan.json \
  --approval "$APPROVED_SHA256" --record record.json --worker-pin "$BUILD_OBSERVER" \
  --original original.tar --candidate held.tar --ledger "$HOME/krino-checks"
```

4. Return the request, result and separately trusted temporary operator fingerprint to **Review a signed run**. Check the matched reply counts and final checkpoint outcome for each process. Save the comparison for later inspection.

The checkpoint only passes after the expected number of matching replies, a clean exit and no extra bytes. A baseline failure blocks the candidate. Candidate failure skips its restart and still exercises the original checkpoint. A restart or recovery failure quarantines the candidate. The signed result carries commitments and counts. Raw replies remain in temporary memory. This exercise measures a bounded application protocol, without sockets or writable service storage. It cannot establish recovery of a database, remote service, customer environment or vulnerability closure.

On a disposable Linux x86-64 worker with the above prerequisites, a standard Debian-family system Python under `/usr/bin/python3`, Chromium and Playwright, run the following optional regression check. It builds two synthetic OCI pairs with the host's Python runtime, forms the requests in Chromium, runs the isolated worker, checks both signatures in the browser and rejects request replay. Run it only on an authorized test account.

```sh
KRINO_TEST_STATE_WORKER=1 KRINO_TEST_FLEET_BROWSER=1 \
  python3 -B -m unittest discover -s scripts -p test_state_recovery.py -v
```
