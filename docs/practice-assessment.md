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
publisher signatures.

## Configuration projections

Use **My assessments → Import evidence** with an authorized, sanitized
export, the capture time, asset and application. No remote requests occur.
The selected configuration technology is an exact asset kind. In a snapshot
use `practice_technology`. An absent kind is rejected. The complete input is
validated and remains visible, including excluded checks as `not_assessed`.
Profiles never change scanner results or count as authorization. The local
job limit of 2,000 practice rows and report limit of 8,000 apply before
filtering. Split large portfolios at application boundaries.

* **OCI image configuration** accepts a JSON config object such as
  `{"os":"linux","architecture":"amd64","config":{"User":"1001:1001"}}`.
  Inspect the Linux image default only. Missing user evidence stays
  insufficient. An unresolved named account requires review. The runtime
  may override the identity. Remove all credentials and environment values.
* **vSphere HA and VMware Tools** accepts one or both fields of
  `{"dasConfig":{"enabled":true,"admissionControlEnabled":false},"toolsVersionStatus2":"guestToolsSupportedOld"}`.
  Enter the vSphere release, for example `8.0.3`. Use separate assets for
  distinct cluster and VM scopes. The example warns on HA capacity and
  recognizes the supported older Tools status. Unmanaged or absent Tools
  are outside managed version checks. Indeterminate updates require review.
  These two importers retain projected observations and the input hash.
* **Pod** derives read-only root, effective non-root declaration, explicit
  capabilities and token automount settings. Non-root container declarations
  override pod defaults. One violating container outweighs unknown settings.
  A pass requires evidence for regular, init and ephemeral containers.
  Select an admission policy only when the platform and release match.
  Policy selection is a human assertion. The Pod properties remain imported.
* **Native** measurements use only the local evaluation worker and its
  authenticated job revision. Importing a matching snapshot cannot obtain
  local measurement status. In configuration exports use `attested` to
  list distinct keys present in `values` that came from an operator.
  Omitted classification defaults to imported observations.

### Interpreting the expanded checks

Each row lists configuration keys. Conditions are explicit. Supply boolean
values as strings. Do not assert eligibility without applicable evidence.

| Scope | Applicability and observed settings |
|---|---|
| Container and Linux image | `read_only_root` for a process, `linux_image` and `default_root` for the image |
| Kubernetes, OpenShift and NKP | `restricted_linux` checks `non_root`. `restricted_linux_122` checks `cap_limit` on Linux 1.22+ policies. `no_api_access_needed` checks `token_automount`. |
| OpenShift 4.18 | `restricted_v2` checks `cap_limit` for an admitted pod. This is one part of the SCC. |
| OpenShift Virtualization 4.18 | `live_migration` checks `migration_network` and, for critical workloads, `post_copy`. Other 4.x releases require review. |
| RHEL, Debian, Ubuntu and Linux | `protected_hardlinks` and, for `aslr_supported`, `randomize_va_space` of 2. Confirm running kernel support separately from distribution version. |
| vSphere 7–9 | `ha_enabled` checks `admission_control`. `tools_managed` checks `tools_incompatible`. |
| ESXi and vCenter 7–9 | `central_only` checks `lockdown` on centrally managed hosts. `scheduled_backup_required` checks `backup_enabled` for the appliance. Validate break-glass access and a restore separately. |
| AOS, AHV and Prism | `rf3` requires `nodes` of at least 5. `guaranteed_restart_required` checks `ha_guarantee`. `pc_cluster_backup` checks `pc_backup_target`. Confirm the documented architecture for the actual release. |
| NKP 2.x | `newer_families` counts newer upgrade families in the approved release inventory at capture. More than two requires maintenance review. Never subtract version numbers or count patch builds. |
| Windows Server and AD | `domain_controller` checks `system_state_backup` for 2016, 2019, 2022 and 2025. |
| PostgreSQL 17 | Production checks `fsync`. A true setting alone cannot demonstrate storage durability. |
| AI and GPU | `nvidia_ecc_required` checks `ecc_current`. Only use for supported devices requiring ECC. Pending changes cannot demonstrate active protection. |
| Cloud recovery | `s3_version_recovery` checks `versioning` on general purpose S3 buckets. `blob_recovery` checks `blob_soft_delete` on Azure. `object_recovery` checks `soft_delete` on Cloud Storage. |
| Storage and network | `managed_configuration` checks `config_restore` for an isolated configuration restore exercise. |
| CI/CD | `external_github_actions` checks `actions_pinned` to full commit IDs. Review upstream trust separately. |

## Review, approval and replay

1. Export the catalog and preserve it with the original snapshot, report,
   exact build revision, public keys, signed packs and review record.
   The digest includes service windows and ordered rule definitions.

   ```sh
   krino report --format catalog > current.json
   sha256sum current.json
   krino report --format catalog --practice-catalog krino.practices/v1.0 > archived.json
   krino report --snapshot capture.json --practice-catalog krino.practices/v1.0 --format dashboard > replay.html
   ```

2. Review before 2027-03-14 UTC and whenever upstream releases or guidance
   change. The dashboard flags archived or overdue rules and expired
   approvals using the viewing clock. Check the public publisher, exact
   product applicability, terms and revision. Compare a locally retrieved
   document's SHA-256 to `source.revision`. Review changed documents manually.
   Never fetch arbitrary links from organizational rules or evidence.
3. Preserve previous definitions, tables and executable revisions. Introduce
   a new catalog version for changes and advance affected rule revisions.
   Keep prior fingerprints in `TestCatalogHistory`. Test unchanged,
   changed and excluded assets, missing measurements and expired exceptions.
   Compare with `--previous prior.json --previous-practice-catalog krino.practices/v1.0`.
   For byte-identical legacy output retain the original executable. Replay
   uses today's renderer and cannot reactivate expired approvals.
4. Select **Draft organizational rule** on a boolean predicate or **Request
   exception** on an eligible finding. Drafts are unsigned. Reviewers must
   verify applicability, licensing, evidence and expiry before signing the
   final bytes. `catalog_sha256` pins the built-ins. Distribute the approved
   JSON and detached signature offline and verify with the CLI above.
   The browser cannot approve requests or change trusted keys.
5. A separately signed pack may include up to 128 `verifications` with
   `asset`, `rule_id`, `revision`, `observed` and `evidence_sha256`.
   This requires the catalog and snapshot hashes, an authenticated current
   producer snapshot with coverage policy, and a different approver key.
   The digest refers to independent evidence retained by the reviewer.
   Krino checks the signature and binding. A human must verify the evidence
   itself and organizational independence. The original result remains
   visible. A confirmation never closes remediation automatically.

### Reference review on 2026-12-14

The catalog records HTTPS references and retrieval digests. A retrieval
date identifies the consulted copy when publishers omit revision dates.
[Pod Security Standards](https://kubernetes.io/docs/concepts/security/pod-security-standards/)
showed a 2026-10-16 update. Microsoft listed 2025-05-12 for directory backup
and 2026-10-05 for blob soft delete. Scope also includes OCI image spec
1.1.1, Linux 6.12 parameter semantics, OpenShift 4.18 and PostgreSQL 17.

Broadcom's accessible developer references define
[HA](https://developer.broadcom.com/xapis/vsphere-web-services-api/latest/vim.cluster.DasConfigInfo.html),
[Tools status](https://developer.broadcom.com/xapis/vsphere-web-services-api/latest/vim.vm.GuestInfo.ToolsVersionStatus.html),
[lockdown](https://developer.broadcom.com/xapis/vsphere-web-services-api/latest/vim.host.HostAccessManager.LockdownMode.html)
and [backup schedules](https://developer.broadcom.com/xapis/vsphere-automation-api/latest/api/appliance/recovery/backup/schedules/get/).
The relevant API introductions include Tools status extensions in 5.0,
lockdown in 6.0 and schedule listing in 6.7. The narrower 7–9 scope is a
Krino policy choice. API semantics do not establish vendor mandates.

Nutanix [support policy §2.9](https://www.nutanix.com/support-services/support-policies-and-faqs)
and the Nutanix Cloud Bible descriptions of
[RF3](https://www.nutanixbible.com/4i-book-of-aos-data-resilience-and-ha.html),
[AHV](https://www.nutanixbible.com/5b-book-of-ahv-how-it-works.html)
and [Prism Central backup](https://www.nutanixbible.com/3e-book-of-prism-pc-backup.html)
inform the predicates. No licensed interoperability lists or vendor
documentation are distributed. Entitlement review, product-specific
exceptions, independent expected outcomes and live validation remain
[release gates](release-readiness.md).
