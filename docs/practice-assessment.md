# Configuration and best practices

Open **Best practices** beneath the task cards. The summary separates
vulnerability instances, failed checks, warnings and missing evidence. Filter
by technology, application, workload, source, category, severity, status or
owner. Select a check for evidence, consequences, scope, references, change
impact and verification. **Remediate vulnerabilities** also shows grouped
practice actions. Counts are estimates. No practice changes are executed.

## Try a workload with no scanner results

1. Start [the local evaluation](evaluation.md) and sign in as an analyst.
2. Choose **My assessments → Import evidence → Configuration and best practices**.
   Select [the synthetic configuration export](../testdata/practices.json).
   Choose all applicable practices and confirm authorization.
3. Open the result, then **Review best practices**. Filter by PostgreSQL
   and lifecycle. The sample orders database is outside the captured
   upstream support window. Two workloads share a recovery exercise.
   The vulnerability coverage gap remains visible.
4. Repeat with a later capture of the same assets. Compare with the earlier
   job. A pass can document an observed correction. Missing observations,
   a withdrawn rule or a changed revision cannot independently verify closure.
5. Use **Export** for JSON, HTML, CSV, Excel or SARIF. Use print to save a
   PDF. Exports cover the report scope, including hidden rows. SARIF carries
   the full assessment in run properties and failed or warning checks as
   individual results. Scanner success refers only to declared scanner runs.

The running-worker assessment measures its own Linux process. Kubernetes
and OpenShift forms evaluate entered settings. Pod, VM, AI and control
imports reuse the existing projections. The normalized configuration
format below accepts customer observations. It cannot authenticate the
collector or reach any API. The example portfolio is synthetic.

## Evidence contract

Use the exact structure in `testdata/practices.json`. A
`krino.configuration/v1` file includes `captured_at` and up to 256 assets
with unique `id`, `application`, `kind` and `configuration`. The worker stores
a projected snapshot, including the submitted source SHA-256, and retains
the vulnerability gap. Keep the original separately. Use sanitized exports
only. The evaluation limits are 4 MiB, 2,000 practice results and 48 jobs.

A normal `krino.snapshot/v1` asset can also carry `configuration` beside
`posture`. Optional configuration fields include numeric product `version`
as text, `architecture`, `owner`, `environment` (production, test or development),
`criticality` (critical, high, standard or low), `exposure` (public, internal or
isolated), `remediation_complexity` (high, medium or low) and `values`.
Values are strings. Use `"true"`, `"false"`, `"unknown"`, `"error"`,
`"manual"` or a numeric version. Omit unavailable observations. Up to 48
names are allowed per workload. Names start with a lowercase ASCII letter
and use lowercase letters, digits and underscores up to 48 characters.
Conflicting values from two projections cause rejection.

For a snapshot, set the top-level `assessment_profile` to an array of
categories or omit it for comprehensive coverage. Supported names are
`hardening`, `industry`, `vendor`, `operations`, `performance`, `resilience`,
`recovery`, `lifecycle` and `compliance`. Excluded checks are marked
`not_assessed`. Vulnerabilities retain the existing scanner evidence,
consensus, coverage and separate risk model under all profiles. Use the
Vulnerabilities filter for that category alone.

| Kinds | Settings or derived evidence |
|---|---|
| evaluation_worker, container, running_container | root, capabilities, privilege_gain, seccomp_filter |
| kubernetes, k8s, running_container, openshift, nkp | host_access, digest_pinned, requests, serves_traffic, readiness, grants_reviewed |
| openshift | restricted_v2 and privilege_gain for 4.18. Other 4.x versions need review. |
| openshift_virtualization | shared_volume_migration and shared_rwx for the shared-disk migration path |
| container_image, oci_image, ci_cd, supply_chain | provenance_verified, a supplied verification outcome |
| linux, rhel, ubuntu, debian, windows, windows_server | patch_current and os_supported. RHEL also uses stream_reviewed. Existing guest records can supply recognizable release labels. |
| vmware, vsphere, vcenter, esxi, nutanix, aos, ahv, prism, nkp, openshift_virtualization | supported and compatibility_reviewed, supplied by an authorized inventory owner |
| active_directory | separate_admin |
| postgresql | version, backups for major 17, remote_clients, tls_required and restore_tested |
| database, storage | restore_tested |
| aws, azure, gcp | human_access and human_mfa, storage_account and secure_transfer, private_bucket and public_access_prevention respectively |
| network, storage | redundant_paths for critical assets |
| ai, ai_workload, ai_inference, gpu | cuda and driver. Inference also uses public, authentication and tls_required. |
| service | monitoring in production, capacity_review for pod workloads and independent control review |

A pod export checks application-container request declarations and probe
handlers. Common decimal and binary quantities must be positive. Other
forms, including scientific notation, yield insufficient evidence. The
check does not predict schedulability. The image and privilege review
includes init and ephemeral containers. Probe presence cannot prove live readiness. GPU checks compare
CUDA 12 and 13 against minimum driver **branches**, with mixed accelerator
inventories requiring review. Full driver, hardware, entitlement, minor patch
and interoperability validation remains external.

Lifecycle evaluations use the capture date. Tables cover PostgreSQL 14–19,
Debian 11–13 LTS, Ubuntu 20.04 through 26.04 LTS standard maintenance and
Windows Server 2016, 2019, 2022 and 2025 extended support. Supply the release
year for Windows Server. Ambiguous time boundaries require manual review.
Extended support contracts and component exclusions require separate proof.

## Decisions and evidence

The nine states are pass, fail, warning, not applicable, not assessed,
insufficient evidence, assessment error, approved exception and manual
verification required. Only explicit observations can pass. Mandatory and
unsupported-boundary violations fail. Conditional and optional deviations
warn. The rule metadata expresses Krino policy choices. Related NIST controls
are cross-references only. An imported automated control result retains its
source claim. Manual and exception claims cannot grant an approval.

Severity, public exposure, criticality, operational consequences, confidence,
change complexity and prerequisite counts inform review priority. Review
urgency never grants deployment authority. No CVSS values are generated for
practice checks. Matching changes group across applications by evidence,
expected value and action, retaining individual rule IDs. Conflicting boolean
requirements on the same asset are flagged and withheld from grouped changes.
The evaluator bounds generated results at 8,000 and uses up to four workers
for batches of at least 128 checks. Preserve exported reports and their exact
software revisions. Reopening a stored snapshot evaluates the retained evidence
with the installed catalog. A historical snapshot alone cannot reconstruct
a retired built-in catalog.

## Approved disconnected rules and exceptions

The CLI accepts a separately trusted Ed25519 signature over the exact bytes
of a `krino.practice-pack/v1` JSON document, up to 128 KiB. Trust the
approver's canonical PEM public key through an independent channel. Keep
private keys and licensed material outside this repository. Use a licensed
source only with permission for this processing and any exported rule text.
The operator must validate the stated license reference. A signature
establishes signer approval, not licensing rights or publisher endorsement.

A pack requires `schema`, `reviewer`, `license_ref`, `revision`, RFC3339
`valid_from` and exclusive `expires_at`, and rules or exceptions. Optional
`snapshot_sha256` restricts use to one exact input and is mandatory for
exceptions. Each of up to 32 `rules` follows
[PracticeRule](../pkg/report/practice_catalog.go). Use an `org.` ID, an
exact list of technology names, optional inclusive major version bounds,
optional environment, criticality and architecture, and optional `when`
naming a required true observation. `expect` is limited to the strings
`true`, `false` and `manual`. Severity and confidence use low, medium or
high. Requirement uses mandatory, conditional, optional or unsupported.
There is no embedded code or external policy download.

For an exception, include an entry under `exceptions` with `asset`,
`rule_id`, `revision`, `compensating_control` and `evidence_sha256`.
Only a current, nonconflicting failed or warning practice can receive an
exception. Imported benchmark claims cannot be waived here. The original
status and justification remain in the report. Up to 128 exceptions are
allowed. Approval expires with the pack. Recheck approval before use.

```sh
krino report --snapshot capture.json --rule-pack approved.json \
  --rule-signature approved.sig --rule-key reviewer.pem --format dashboard > review.html
```

For comparison include `--previous prior.json`. Supply the earlier approved
pack with `--previous-rule-pack` and `--previous-rule-signature` using the
same trusted key. Both approvals must still validate. Signed packs are a CLI
feature. The local dashboard cannot enroll signers or upload executable rules.

## Source and review boundaries

[Catalog entries](../pkg/report/practice_catalog.go) record the publisher,
URL, retrieval day and SHA-256 of the public document consulted. Web pages
can change even when the underlying guidance is unchanged. Verify the
publisher and relevant release before updating a predicate. Use the
[third-party review policy](third-party-integration-policy.md) before
redistribution. The rules are original Krino interpretations. No upstream
document, proprietary benchmark or external executable is bundled.

The review used official HTTPS pages including Kubernetes documentation
(CC BY 4.0), OWASP cheat sheets (CC BY-SA 4.0), PostgreSQL documentation
and the PostgreSQL license page, the NIST OSCAL catalog 5.2.0 and vendor
documentation. Retrieval hashes are provenance records, not independent
publisher signatures. Broadcom's article returned a loading page. VMware
coverage therefore uses generic support and inventory checks. Nutanix
checks use the public policy and customer evidence, without access to the
licensed support matrix. Full licensing and independent rule verification
remain open. See [release readiness](release-readiness.md).
