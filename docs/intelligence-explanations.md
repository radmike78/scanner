# Explain a finding

Open **Integrations → registry → repository → Inspect → assessment → component → vulnerability**. The heading distinguishes reported severity from the urgency of a review. Read the plain-language summary, read **Why this priority**, then expand a consequence, **Priority evidence**, **What to do and when**, the scanner observations and **How to verify the repair**. The linked report also has Executive, Administrator and Security engineer views. Keep the exported assessment with its original signed inputs for audit.

For example, a vulnerable Log4j Core build could allow someone to run instructions through text the application logs. Check whether this application logs outside input through the affected component. If it can read invoices, check whether that path exposes them. Having only the API library does not establish this risk. A public report of exploitation warrants prompt investigation even if the local build is unknown. It does not document an incident here.

## Compare saved findings with current intelligence

In the registry or repository summary, expand **Public intelligence**. **KEV matches** counts distinct reported CVEs listed in the CISA Known Exploited Vulnerabilities catalog included with current signed research. Open **Source fingerprints** for the revision and catalog hashes. A listing documents exploitation somewhere. It cannot establish exposure in this application.

- An exact CVE match and a pinned KEV source are both required. A positive count may cover only part of the reported set. With no positive matches, incomplete research shows **Unknown**. **None listed** requires a catalog lookup for every reported CVE in view. Missing assessments and incomplete scanner runs still limit the inventory.
- A saved report can claim a listing absent from the current lookup. **KEV sources differ** identifies these exact CVEs. Compare dates and the original observations. An omitted CVE has unknown coverage and cannot establish disagreement or remediation.
- One snapshot can contain several images. Each distinct application and manifest in the snapshot contributes its own findings. A second tag for the same image adds no duplicate instances. Prior snapshots remain in history.
- Refresh the inventory after importing a new revision. When the current research expires, a loaded summary requests reassessment. The detail view requires a fresh read when the association, signed placement or research expires. The original report remains available.

The analyst-only `/local/image-history` response preserves scanner mentions in `kev`. The optional per-image `research` object includes `retrieved`, `expires`, revision `sha256`, exact CVE matches in `matched`, the optional KEV source revision in `kev`, and its positive matches in `listed`. Empty lists may be omitted. These facts add no scanner runs, votes or approval.

## Evidence and decisions

- Original scanner statements, approved public sources and reviewer observations have separate provenance. A source adds no scanner vote. The exact canonical CVE is the lookup key after existing normalization. An unmatched ID keeps its original evidence. The historical scenarios explain known issues even offline. They cannot supply current exploitation status, version applicability, patch approval or closure.
- [Signed placement](contextual-review.md) may include short reviewed labels for `business_function`, `read_scope` and `write_scope` plus `credential_access_observed`. Use resource categories such as transaction records. Never include customer values, credentials or connection strings. Only supported impact dimensions enable conditional read, write and downstream effects. Missing evidence leaves access unconfirmed. A finding with an exact package scope, affected status and vendor advisory basis may include a `reviewed_vendor_version`. Cite the source and explain the package stream. Verify the target independently against the advisory, transaction and service requirements before approval.
- The existing review rank is a floor. Approved CISA active exploitation, pinned KEV, EPSS and supported CVSS 3 vectors can raise that rank through the same policy. CVSS 4 conditions are interpreted without deriving a score. A high technical score alone cannot trigger immediate repair. The urgent repair path requires a scoped affected review, a proposed repair, no evidence hold and either reported exploitation or observed function use on a reviewed internet-facing service. Otherwise urgent findings call for investigation. Matching lower urgency findings can enter accelerated or scheduled review. Signed fixed or unaffected conclusions retain a scoped review hold. Contradictory same-version vectors block repair selection. Troubleshoot disagreements per source, including backports and binary versus source versions.
- Compare the least disruptive vendor repair first. Use a supported dependency or base replacement if needed. Validate independently on the exact artifact, exercise affected transactions and permissions, check new findings and restore the baseline. A proposal, mitigation or completed change cannot close a vulnerability.

## Protection and repair options

Open the component and finding, then expand **Protection and repair options** and **How to verify the repair**. Thirteen historical scenarios now separate temporary exposure reduction, a product-specific repair path and functional checks. The installed release, relevant software branch, service exposure and control effectiveness still require scoped evidence. A hold remains in force when the proposed version or coverage is uncertain. Disputed or stale evidence cannot select this repair path.

For CVE-2024-39689 a client using an affected certifi trust list may trust the wrong destination. Keep certificate checks enabled and restrict unnecessary outbound traffic. Replace the affected bundle, refresh separately copied trust files and restart clients that read them at startup. Verify both required connections and rejection of a chain trusted only through the removed authority. The first listed fix boundary does not establish that a particular running process uses the corrected list.

At image level, **Configuration risks** uses only accepted workload review fields. It can flag an unconfined system call filter, extra Restricted Linux capabilities, uncovered network directions or the combination of a mounted secret and writable storage. Each observation includes potential impact, corrective options, side effects, checks and a pinned Kubernetes source. Missing fields produce no endorsement. These observations do not change signed practice pack hashes or establish CIS, OpenShift, DISA or NSA/CISA compliance.

## Schedule different source intervals

On a connected Linux staging host, run this command from an operator timer, for example every 15 minutes. Keep the current public scope pin in the timer configuration. Do not put a customer inventory or credential in the staging directory.

```sh
python3 -IB scripts/prepare_intelligence.py --stage-dir "$PRIVATE_STAGE" \
  --renew-from "$APPROVED_PUBLIC_SCOPE_SHA256" --schedule-hours 4 12 8 6
```

This example refreshes CVE Program records every four hours, NVD every twelve, Debian OSV every eight, and GitHub together with its OSV aliases every six. Each interval must be 1–23 whole hours. Only approved combinations are fetched. The first tick fetches every configured source. Later ticks fetch just the sources due. A concurrent run fails closed. A tick with nothing due exits successfully without a download. Use a private, owner-only local directory supporting advisory locks and atomic renames.

A successful change prints a new pending digest. Retain the original approved file, its `<scope>.cursor` and the pending file named inside the cursor. The cursor records retrieval times and serves only as a staging cache. Expiry is capped at 24 hours after the **oldest** input was fetched. If a source fails, repair the input or connection and run the timer again. The previous cursor remains in force. Changing the public identifier set requires a newly reviewed scope. Keep KEV and EPSS under their separate catalog approval procedure. Review and sign the complete pending bundle before transferring or activating it. No timer runs on the disconnected processor.

## Renew an approved public scope

On an authorized connected staging host, schedule the following command before the existing bundle expires. Pin a previously reviewed public staging file named `<sha256>.pending` in an absolute private directory. Only public CVE program identifiers may be approved for this purpose. Never derive the pin from an incoming customer report.

```sh
python3 -IB scripts/prepare_intelligence.py --stage-dir "$PRIVATE_STAGE" --renew-from "$APPROVED_SCOPE_SHA256"
```

The full scope is checked before requests. Renewal repeats the existing per-record CVE, NVD, GitHub/OSV and Debian OSV selections. Each replacement is a new private pending file. A missing source blocks replacement. Keep the old signed file and expiry, review the new one independently and follow the existing signing and rollback checks below. Use the same signed import on disconnected sites. This operation has no access to local workload inventories, does not expand the public list or activate data, and cannot substitute for complete intelligence synchronization.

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
4. Reopen an assessment to recompute affected findings and campaigns. The processor checks the pin, key, signature identity and time on reads, reusing a verified index in memory. Only matched records enter the authorized view. The [schema 9 ledger](platform-storage.md#research-migration) preserves retrieval and publisher revision checks across restarts and omitted IDs. Previously opened pages and exported results are snapshots. Keep the operator archive for independent recovery checks.

## Repeatable checks

Run `go test -count=1 ./pkg/report ./pkg/cverecord ./cmd/krino-local ./pkg/threat` and `python3 -B -m unittest discover -s scripts`. For real public source ingestion, stage the [candidate list](defensive-research.md#public-explanation-candidates) and run the following within the retrieval window.

```sh
python3 -B scripts/prepare_intelligence.py CVE-2021-44228 CVE-2021-4034 CVE-2024-3400 CVE-2025-29927 CVE-2023-22515 CVE-2014-0160 CVE-2023-44487 CVE-2024-21626 CVE-2024-3094 CVE-2024-39689 CVE-2024-6387 CVE-2022-22965 CVE-2024-27198 > corpus.json
KRINO_PUBLIC_RESEARCH_TEST="$PWD/corpus.json" go test -count=1 -v ./pkg/report -run '^TestPublicExplanationCorpus$'
```

Move staging files outside the checkout. The opt-in test uses an ephemeral key. It checks ingestion, citation, response bounds and lack of unsupported repair authority. Independent assessment of wording, effectiveness and applicability remains open. Run the existing rootless evaluation browser suite and PostgreSQL tests on disposable hosts. See [release readiness](release-readiness.md) for operational gaps.

## Compare advisory versions and watch renewals

On a separate connected staging host, use approved public IDs. The two repeatable options request specific public supplements. Debian uses distribution data through OSV. The GitHub option joins reviewed GHSA records to their OSV representations by exact GHSA ID and CVE alias. These representations can have the same upstream publisher. They add no independent votes. Check the original vendor bulletin and license before relying on or transferring the material.

```sh
umask 077
mkdir -m 700 "$PWD/pending"
python3 -B scripts/prepare_intelligence.py CVE-2021-44228 CVE-2024-6387 CVE-2024-39689 \
  --github CVE-2021-44228 --debian CVE-2024-6387 --github CVE-2024-39689 \
  --nvd --stage-dir "$PWD/pending"
```

The printed SHA-256 identifies a private `<digest>.pending` file. Schedule the Python command with the site's existing timer, for example every 12 hours with a 15-minute timeout. Monitor failures and quota, archive completed reviews and alert before the 24-hour maximum expires. Allow HTTPS only to the existing public sources, api.osv.dev and api.github.com from staging. No customer queries go to these services. A failed request, ambiguous identity or oversized result stops staging. No unattended signing, key distribution or activation. Verify the pending bytes and follow **Approve, transfer and replay** above, computing the final digest again after any signal enrichment. Send only approved signed bytes and separately verified public trust material to disconnected sites.

Use the three-ID example before promotion for an optional compatibility test. It signs in memory with a disposable test key and never changes active trust.

```sh
KRINO_PACKAGE_RESEARCH_TEST="$PWD/pending/$DIGEST.pending" \
  go test -count=1 -v ./pkg/report -run 'PackageResearch|NVDRevision'
```

In **Package advisory comparison**, check the version, package scope, dates, source hashes and supported range count.

- A signed workload reviewer must link the exact installed component and package scope to a source name and version. For `deb`, supply the Debian source version including the epoch and use a distribution such as `debian-12`. Only an OSV ecosystem interval from zero to a fixed boundary in that release is compared with Debian ordering. For [DSA-5724-1](https://www.debian.org/security/2024/dsa-5724), Debian 12 OpenSSH reaches the boundary at `1:9.2p1-2+deb12u3`. Matching or exceeding that version alone cannot establish a vendor backport on this binary.
- For `pypi` and `maven`, the reviewed package name (including Maven group), installed version and source version must identify an explicitly enumerated OSV version. Support is limited to simple numeric release intervals. The GitHub range and first patched version must agree before displaying a boundary. For [Log4j](https://github.com/advisories/GHSA-jfh8-c2jp-5v3q), 2.12.1 and 2.14.1 have different historical boundaries. Neither boundary is a recommendation for a safe current release. Review later advisories, compatibility and support before choosing a target.
- Unsupported ranges, other streams, missing context and unlisted versions cannot establish safety. Disagreements trigger investigation. Verify the package origin and signed vendor statement separately. A publisher revision may change after the example was captured. Investigate a failing comparison before updating expectations.

### Fleet replay

Add `--research-dir /absolute/read-only/research` to both [fleet commands](software-assurance.md#monitor-a-fleet). Give the manager and reader the same signed archive and current pin. Use a separate reviewer key for the file inventory. The existing manager timer checks the pin each cycle. A reader can only use a manager-accepted revision. Review the emitted notices with `software-notices`. A failed cycle requires investigation. Previously enrolled targets read without the directory expose historical tasks with research required.

The manager indexes up to 50,000 exact package versions per approved bundle. Signed file inventories can yield new Maven and PyPI leads from unqualified exact versioned package URLs and corroborating name and version. The dashboard keeps these leads on hold with no scanner credit or trial authority. Existing findings can rise in priority and shorten deadlines. Missing matches remain historical, with no automatic closure. Refresh the separately signed file assessment to update the underlying workload evidence. Registry findings refresh on authorized replay. The archive has no authority to change the signed inventory, suppress a scanner or deploy a fix.


## Offline observation correlation

On a worker-origin snapshot the processor joins exact package identifiers to current approved advisory entries when opening the finding. An imported string cannot opt into this path. Reviewed workload decisions continue to use their explicit package scope. Debian requires a verified source-package mapping. Upstream npm and Go coverage is limited to unscoped npm names or exact module paths, stable three-part releases, an explicit affected version list and one introduced/fixed range. GitHub and OSV must agree on the package and range to show a fixed boundary. They may share a source. The boundary is a planning lead. Conflicting proposed versions place selection on hold. No automatic downgrade, exception, closure or publication follows.

Registry totals and campaign summaries replay the current public index. Repository-specific signed workload context stays on the corresponding linked view. Missing records fall back to limited explanations. The console never submits observed identifiers to a remote research service. Additional sources require approved staging and independent signing. Expiry applies even when a local cached index is available.

### Reading the impact and verification sections

The registry review places the reason for urgency beside the likely impact. Expand **Potential consequences and conditions** for the access assumed by the severity vector, then **How to verify the repair** for a specific functional check. For CVE-2024-39689, an affected certifi trust list can incorrectly accept a server identity. A client using a separate trust store may behave differently. Keep certificate checks enabled, test a permitted connection and require rejection of chains relying solely on the removed root. The first published corrective boundary does not establish vendor support, current safety or the active trust store.

The signed workload review optionally records `storage_access` (read or read-write), `secret_mount_observed`, up to 16 distinct uppercase `added_capabilities`, `seccomp` (runtime-default, local-profile or unconfined), `selinux` (enforcing, permissive or disabled) and `ingress_policy` and `egress_policy` (selected or unselected). Use authorized observations only. Never include secret contents. Omission means unknown. Policy selection cannot prove that traffic was blocked. Exposure, mounted storage, permissions and business effects remain conditional on the affected operation. A tested control needs its own scoped evidence and expiry.

Exact GitHub and OSV matching also accepts restricted, lowercase crates.io, NuGet and RubyGems package identities with stable numeric three-part releases. Require explicit affected versions, a single supported range, shared advisory identifiers and agreement on the boundary for a repair suggestion. These are limited correlation tests and do not imply new package collectors. No workload identifiers or component lists are sent to public services. Missing, stale or conflicting public research cannot supply an approved target.

## Renewal and corrective actions

See [repair plans](repair-plans.md) for the read-time decision and evidence. The historical examples supplement the general package and weakness rules. When identifiable weakness families disagree the general rules withhold class-specific advice.

An approved scheduler can invoke the public-only stager hourly in a connected research environment.

```sh
python3 -IB scripts/prepare_intelligence.py --stage-dir "$PENDING" \
  --renew-from "$APPROVED_PUBLIC_SCOPE_SHA256" --if-due-hours 6
```

The threshold is 1–24 hours. Before the window it exits successfully without network retrieval. Inside the window it uses exactly the pinned public scope and stages a new pending file. Serialize runs and retain a single outstanding request per scope. Review, sign and advance the approved pin separately. Failure never extends validity. Neither workload data nor discovered IDs are sent. This does not obtain support assertions or register new sources automatically.

## Check a signed update offline

Before changing `research.current`, an operator can compare the last approved research bundle with its proposed replacement. This read-only check uses neither network access nor workload inventory. Give the operator both complete files in the private archive, each named `<sha256>.json`, with its corresponding 64-byte detached `<sha256>.sig`. Use a separate, trusted canonical Ed25519 PEM public key outside that directory. Require absolute paths without links, a private directory and files inaccessible to group and other users. Obtain both expected lowercase SHA-256 pins from the change record independently of the media.

```sh
umask 077
krino research-diff --directory "$PRIVATE_ARCHIVE" --key "$RESEARCH_PUBLIC_KEY" \
  --prior "$LAST_APPROVED_SHA256" --next "$PROPOSED_SHA256"
```

Use the same command in the receiving site's scheduler after each authorized delivery. Save stdout and exit status together in the change record.

- Success produces a `krino.research-diff/v1` JSON document. Check `updated_sources` for changed CVE, NVD, GitHub, OSV or signal revisions. The sorted `reassess` list identifies public CVEs whose evidence or projected signals changed. A refreshed KEV or EPSS file alone need not change every CVE. An absent score is different from a score of zero.
- A historical baseline may be authenticated for comparison only. If it has expired, the output marks `previous_expired` and requests a full replay. Expired research never becomes current through this command.
- A decrease in coverage emits the affected sources under `missing_sources` and exits unsuccessfully. Hold the update for review. Do not interpret omissions as fixes. Invalid pins, stale incoming data, mismatched signatures, non-advancing retrieval times, publisher rollback, conflicting same-date revisions or inconsistent projections of an identical signal file fail the check. Never consume an unsuccessful result as approval.

The check compares one pair under the same signer. A key rotation requires a separate trust review. It does not edit the pin, enqueue jobs or close findings. Follow **Approve, transfer and replay** and the fleet procedure above. Standalone in-memory readers keep publisher revision limits for up to 100,000 source identifiers across omissions during the process lifetime. The existing PostgreSQL ledger provides durable tenant-specific rollback checks. Neither the standalone check nor the pairwise comparison replaces that ledger.

## Ubuntu and public ranking feeds on the staging host

Authorize only public identifiers. For example, stage the Ubuntu OSV record for OpenSSH alongside its CVE Program record.

```sh
python3 -IB scripts/prepare_intelligence.py --stage-dir "$PRIVATE_STAGE" \
  --ubuntu CVE-2024-6387 CVE-2024-6387
```

The output is a pending digest. After reviewing the public scope, use the renewal timer above. An optional fifth interval in `--schedule-hours 4 12 8 6 8` controls Ubuntu separately. Four values keep the Debian interval for any Ubuntu sources. Renewal cannot add new sources to the approved scope.

Use exact reviewed `deb` source identities with distribution `ubuntu-22.04` (jammy) or `ubuntu-24.04` (noble). The importer checks the upstream CVE link, source package URL, series and a simple closed source interval. A binary version, another series, an unsupported interval or an ESM-only entry gives no matching boundary. An equal boundary is vendor evidence for the reviewed source. Verify the actual installed binaries independently before considering closure.

A connected Linux timer can also retain the exact public catalog bytes while reducing the staged scope. Use a custodian-controlled private directory (0700), a separate independently approved SHA-256 per catalog and a fresh private output for each run. Use the digest printed by the successful staging tick for `PENDING`. Never interpret the no-renewal message as a digest.

```sh
umask 077
krino research-signals --acquire-dir "$CATALOGS" \
  --kev-sha256 "$KEV_PIN" --epss-sha256 "$EPSS_PIN" \
  < "$PRIVATE_STAGE/$PENDING.pending" > "$REVIEW_OUTPUT"
```

Only this explicit acquisition option enables the fixed HTTPS locations in the ranking stage. Omit a pin to omit that feed. No application data or identifiers are sent. A verified cached copy avoids another request. Each original is limited to 128 MiB, stored as `kev-<pin>` or `epss-<pin>`, and rechecked by the offline feed parser. Preserve the catalog bytes and pins for review. Reject failed or empty outputs. Investigate an inconsistent cache entry or abandoned `.part` under the custodian account before retrying. Retention and space limits belong to the staging host. A cached file grants no activation authority. Continue with independent review and signing. Use the local file flags on disconnected hosts.

## Receive a signed pair of catalog pins

An unattended staging job can consume an approved custodian delivery over
its private input pipe. Provision the custodian Ed25519 public key's DER
SPKI SHA-256 independently and obtain the pending research document digest
from the local preparation job. Use a fresh unsigned research revision
without embedded ranking signals.

```sh
umask 077
krino research-signals --catalog-signer "$CUSTODIAN_SPKI" \
  --research-sha256 "$EXPECTED" --kev "$KEV_FILE" --epss "$EPSS_FILE" \
  < exchange.json > pending.json
```

On a connected Linux staging host only, replace the two file options with
`--acquire-dir "$PRIVATE_CACHE"` for fixed-origin acquisition. Never add
manual catalog pins in this mode. Verify the exit code before handing the
output to a separate reviewer. Discard partial output on error.

The exchange is JSON with `public_pem` (canonical PEM text) and three
standard padded base64 values. They are `research` (original bytes),
`grant` (custodian's exact JSON bytes), and `signature` (raw Ed25519
signature over grant bytes). The grant has schema `krino.catalog-grant/v1`
in the `schema` field, `research_sha256`, `kev_sha256`, `epss_sha256`
and RFC 3339 `issued` and `expires` timestamps. It must start at or after
research retrieval, last at most one hour and end by research expiry.
The three hashes are lowercase hex. No network addresses are accepted.
Reprocessing the same grant during its window can restage the same pins.
Keep the exchange for review. Existing revision checks, independent
approval, signing and activation remain mandatory.
