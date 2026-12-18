# Explain a finding

Open **Integrations → registry → repository → Inspect → assessment → component → vulnerability**. The heading distinguishes reported severity from the urgency of a review. Read the plain-language summary, then expand a consequence, **Why this priority**, **What to do and when**, the scanner observations and **How to verify the repair**. The linked report also has Executive, Administrator and Security engineer views. Keep the exported assessment with its original signed inputs for audit.

For example, a vulnerable Log4j Core build could allow someone to run instructions through text the application logs. Check whether this application logs outside input through the affected component. If it can read invoices, check whether that path exposes them. Having only the API library does not establish this risk. A public report of exploitation warrants prompt investigation even if the local build is unknown. It does not document an incident here.

## Evidence and decisions

- Original scanner statements, approved public sources and reviewer observations have separate provenance. A source adds no scanner vote. The exact canonical CVE is the lookup key after existing normalization. An unmatched ID keeps its original evidence. The historical scenarios explain known issues even offline. They cannot supply current exploitation status, version applicability, patch approval or closure.
- [Signed placement](contextual-review.md) may include short reviewed labels for `business_function`, `read_scope` and `write_scope` plus `credential_access_observed`. Use resource categories such as transaction records. Never include customer values, credentials or connection strings. Only supported impact dimensions enable conditional read, write and downstream effects. Missing evidence leaves access unconfirmed. A finding with an exact package scope, affected status and vendor advisory basis may include a `reviewed_vendor_version`. Cite the source and explain the package stream. Verify the target independently against the advisory, transaction and service requirements before approval.
- The existing review rank is a floor. Approved CISA active exploitation, pinned KEV, EPSS and supported CVSS 3 vectors can raise that rank through the same policy. CVSS 4 conditions are interpreted without deriving a score. A high technical score alone cannot trigger immediate repair. The urgent repair path requires a scoped affected review, a proposed repair, no evidence hold and either reported exploitation or observed function use on a reviewed internet-facing service. Otherwise urgent findings call for investigation. Matching lower urgency findings can enter accelerated or scheduled review. Signed fixed or unaffected conclusions retain a scoped review hold. Contradictory same-version vectors block repair selection. Troubleshoot disagreements per source, including backports and binary versus source versions.
- Compare the least disruptive vendor repair first. Use a supported dependency or base replacement if needed. Validate independently on the exact artifact, exercise affected transactions and permissions, check new findings and restore the baseline. A proposal, mitigation or completed change cannot close a vulnerability.

## Prepare a public revision

Only an authorized research operator on a separate connected machine should stage updates. Use a preapproved public list independent of customer findings. Never send an inventory to this command. The optional NVD lookup sends the same identifiers to NIST. Review feed terms, attribution and rate limits before use. Keep original records private.

```sh
umask 077
python3 -B scripts/prepare_intelligence.py --nvd CVE-2021-44228 > staged.json
```

The script deduplicates up to 256 IDs, requests the CVE Program record over HTTPS and retries unavailable data from the CVEProject GitHub mirror. It rejects redirects. Each record is limited to 1 MiB. Allow at most 16 MiB for the signed file. Use an external scheduler with an execution deadline to stage a fresh file before 24 hours. Discard failed or incomplete runs. Review original CVE and optional NVD bytes in the base64 fields with an isolated data viewer. Treat all external prose and links as untrusted.

Optionally add independently approved, **local** CISA and FIRST snapshots before signing. Supply pins from the feed approval process, never calculated on the fly from an untrusted download. Omit both arguments for an unavailable source. If neither is available use staged.json directly.

```sh
krino research-signals --kev kev.json --kev-sha256 "$KEV_PIN" \
  --epss epss.csv.gz --epss-sha256 "$EPSS_PIN" < staged.json > reviewed.json
```

This stage uses the existing threat feed checks, retains publication dates and digests and shortens expiry to the earliest feed deadline. It emits a subset for review. Independently reproduce the projection and compare with publisher data. A signature authenticates the reviewer's projection. It does not authenticate the upstream publisher by itself.

## Approve, transfer and replay

1. Review the new records and source dates against the last authorized digest. Reject withdrawals, unapproved omissions, source rollbacks and expired inputs. Preserve signed versions, pins, retrieval logs and original sources in the operator's access-controlled archive. Retain the last good version only until its own expiry.
2. Have a separate authorized authority sign the exact JSON bytes with a dedicated Ed25519 key. Provision its canonical PKIX PEM public key as `research.pem` in the processor's existing read-only `/peer/context` mount. Never copy a private key to Krino. Verify the detached binary signature and independently transmitted SHA-256 before activation, including on a disconnected host.

```sh
openssl pkeyutl -verify -pubin -inkey research.pem -rawin -in reviewed.json -sigfile reviewed.sig
sha256sum reviewed.json
```

3. Stage the file as `<sha256>.json` and signature as `<sha256>.sig`. Atomically replace `research.current` last with the approved 64 lowercase hexadecimal digits and a newline. Only the trusted pin administrator can change this volume. Remove the pin for revocation. Key rotation requires fresh approval.
4. Reopen an assessment to recompute affected findings and campaigns. The processor checks the pin, key, signature identity and time on reads, reusing a verified index in memory. Only matched records enter the authorized view. It rejects retrieval rollback and older publisher dates across consecutive loaded revisions. Across restarts or omitted IDs the administrator must maintain the rollback ledger. Previously opened pages and exported results are snapshots. No database schema change, model, network access from the processor or automatic deployment is required.

## Repeatable checks

Run `go test -count=1 ./pkg/report ./pkg/cverecord ./cmd/krino-local ./pkg/threat` and `python3 -B -m unittest discover -s scripts`. For real public source ingestion, stage the [candidate list](defensive-research.md#public-explanation-candidates) and run the following within the retrieval window.

```sh
python3 -B scripts/prepare_intelligence.py CVE-2021-44228 CVE-2021-4034 CVE-2024-3400 CVE-2025-29927 CVE-2023-22515 CVE-2014-0160 CVE-2023-44487 CVE-2024-21626 CVE-2024-3094 CVE-2024-39689 CVE-2024-6387 CVE-2022-22965 CVE-2024-27198 > corpus.json
KRINO_PUBLIC_RESEARCH_TEST="$PWD/corpus.json" go test -count=1 -v ./pkg/report -run '^TestPublicExplanationCorpus$'
```

Move staging files outside the checkout. The opt-in test uses an ephemeral key. It checks ingestion, citation, response bounds and lack of unsupported repair authority. Independent assessment of wording, effectiveness and applicability remains open. Run the existing rootless evaluation browser suite and PostgreSQL tests on disposable hosts. See [release readiness](release-readiness.md) for operational gaps.
