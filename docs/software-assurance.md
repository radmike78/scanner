# Local software inventory and assurance

This evaluation profile covers approved local Python wheels and npm
`package-lock.json` files on Linux amd64. It does not install the artifact
or inspect a live workload. A file SHA-256 identifies file bytes. Never
substitute it for an OCI platform manifest. Existing image verification
with a publisher identity and issuer or a trusted key remains separate.

## Collect and retain

Use Go as pinned in go.mod, an unprivileged account and a private working
directory. Provision [the approved external tool versions](third-party-integration-policy.md#local-inventory-and-offline-signature-tools)
under a trusted path. Do not mount runtime sockets or credentials. Deny egress
and enforce process, CPU and memory limits in the evaluation environment.
The CLI disables update checks, strips the child environment and sets
deadlines. It does not create an OS sandbox. Supply no confidential files.

```sh
umask 077
go build -o ./bin/krino ./cmd/krino
./bin/krino sbom generate --application "TLS lab" --syft /opt/tools/syft \
  --artifact /private/lab/certifi-2024.6.2-py3-none-any.whl \
  --output before.results > before.json
./bin/krino import-results --input before.results --output before.snapshot
./bin/krino report --snapshot before.snapshot --format dashboard > before.html
```

The create-only results file contains the original Syft JSON, CycloneDX 1.7
and SPDX 2.3 JSON bytes in base64. One inventory supplies all three formats.
The JSON summary contains known gaps, PURLs, licenses, hashes and dependency
IDs where available. Unknown components can leave gaps. Ambiguous identities,
conflicting package sets and invalid references fail closed. Keep the original
files privately for replay. Standalone import also accepts one of
`--syft`, `--cyclonedx` or `--spdx` with `--application`, an RFC3339
`--captured` and `--manifest sha256:FILE_HASH` for these file profiles.
Limits include 8 MiB input, 2,000 wheel members, 16 MiB expanded wheel,
1 MiB per child stream, and 4 MiB encoded envelope. Empty inventories
never count as security coverage.

Run `./quickstart.sh`. In **Settings → My assessments → Import evidence**,
choose **Multi-engine results** and upload the results file. **History →
Search software inventory** searches stored file assessments by application,
digest, package, version and license. Open a match and expand **Imported
evidence** on Overview. Repeat for another version under the same application.
The existing local database retains the input and review history until
reset or uninstall. Imports cannot vouch for signatures or deployment state.
Use the following separate verifier.

## Verify without a registry

Obtain the public key and expected lowercase SHA-256 of its DER
SubjectPublicKeyInfo from an independent trust administrator. Never derive
the trusted value from a supplied evidence package alone. The offline
profile accepts only private Cosign v0.3 bundles with an ECDSA P-256 public
key hint. It checks the signed blob digest and the DSSE signature,
in-toto v0.1 subject, predicate type and complete CycloneDX JSON content.
Object order may differ. Values, including large integers, must agree.

```sh
./bin/krino sbom verify --key /trust/publisher.pub --key-sha256 "$PUBLISHER_PIN" \
  --artifact "$WHEEL" --signature before.sig --input before.results \
  --attestation before.att > before.proof.json
```

Omitting both attestation flags verifies only the blob. This proof covers
neither the other formats nor the application label. Keep the verification
receipt and original signed objects. The offline policy has no transparency
log, trusted signing time, revocation service or keyless identity proof.
Use independent trust distribution and rotation. Do not relax public
registry verification to accept a private bundle. Workers receive no signing
credentials. Release signatures require separate authorization and custody.

## Review a change in intelligence

Use an independently reviewed update to a saved inventory. A reviewer
copies the original krino.results/v1 file with one asset and all three
unchanged documents. Set the asset's `inventory_at` to the original
`captured_at` and the top-level `captured_at` to the new UTC review time.
Populate one asset run with `engine` krino, `status` partial, a reviewed
`version`, `lineage`, and `feed` equal to the lowercase 64-hex SHA-256
of the reviewed intelligence. Its native `report` contains `asset` equal
to the file identity and `observations` using the original Syft component
IDs and exact installed versions. Include advisory, severity and supported
proposal where evidenced. Sign the entire update as a blob outside the
worker, using a separate reviewer identity. Supply the actual latest
retained version and keep the detached bundle with the new version.

```sh
./bin/krino sbom reassess --previous before.results --input update.json \
  --signature update.sig --key /trust/reviewer.pub --key-sha256 "$REVIEWER_PIN" \
  --output reviewed.results > delta.json
```

The command rejects cross-application changes, changed original documents,
future or non-increasing times, unchanged feed identity and reviews at least
24 hours old. It reuses comparison, priority and campaign calculations.
Read `assessment.comparison` for additions and absences, and import the
new file into My assessments. No absence authorizes closure. Review time
does not refresh package capture time. This operator-triggered path trusts
the reviewer for the intelligence and advisory applicability. It does not
fetch a feed, prevent selection of an older baseline, sign a decision,
or perform background matching or automatic campaign transitions.

## Compare with a disposable trial

Generate and verify the second wheel as above. Run the existing authorized
certifi rehearsal separately. Use its raw observations for the comparison.

```sh
./bin/krino sbom compare --before before.results --after after.results \
  --observations /private/lab/observations.json > assurance.json
```

The optional Linux replay checks exact package identities and baseline,
candidate and recovery hashes. A failed mandatory probe writes the result
and exits unsuccessfully. The replay remains unverified. It cannot certify
the execution environment, establish a complete CVE delta or approve a
change. The comparison alone does not verify a signature.

For the offline integration test, provide the two unmodified public wheels
pinned by deploy/automation/lab/exercise.py and absolute paths to tools.
Use a disposable isolated lab with Python 3, Bash, coreutils and OpenSSL.
The two optional arguments are successful and intentionally failed raw lab
observations in that order. Omitting both skips the trial checks.

```sh
KRINO_BIN="$PWD/bin/krino" SYFT_BIN=/opt/tools/syft COSIGN_BIN=/opt/tools/cosign \
  WHEEL_DIR=/private/lab/wheels scripts/test_supply_chain.sh \
  /private/lab/pass.json /private/lab/health-failure.json
```

The script uses temporary test-only publisher and reviewer keys and
private signing configuration. These test signatures convey no release
approval. There is no registry publication or production deployment.

## Regression feed review

The scheduled workflow checks both expiry clocks every three hours from
main. Within 12 hours of expiry it checks public upstream agreement for
Trivy, embedded dates and archive identities, and Anchore metadata and
archive integrity for Grype. An insufficiently fresh or invalid replacement
fails the check. Only allowlisted public metadata can pass to a separate
draft job. The existing private database regression stays private.

By default maintainers review the summary. To opt in to draft PRs, a
repository administrator must permit GitHub Actions to create pull requests,
allow the job's contents and PR write permissions and set repository variable
`KRINO_FEED_REVIEW_PRS=true`. The bot never merges. GitHub can suppress
workflows on token-created events. Have a maintainer trigger required checks
on the proposed revision, run the private offline regression with approved
databases and verify current dates before promotion. Review failures and
missed schedules manually. No expiry override is available.
