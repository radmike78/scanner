# Unified reporting

Default to an executive summary with progressive drill-down: portfolio > workload/application > corrective action > finding > scanner evidence. All views derive from the same immutable assessment snapshots.

## Scope and aggregation
Allow any combination of containers, Kubernetes, VMs/hosts and AI workloads; filter by application, environment, owner, asset, cluster, scan time and scanner. Support saved scopes. Deduplicate using canonical asset identity, component identity/location and advisory aliases; preserve distinct affected instances and original observations. Never sum scanner totals as unique findings. Distinguish unique CVEs, affected instances and raw observations. Record snapshot timestamps, coverage, stale data and failed/unsupported scans. Do not interpret absent observations as remediation.

## Independent dimensions
- Severity: vendor/CVSS source and version.
- Confidence: confirmed, corroborated, single-source, disputed, unknown, verified false positive; distinguish scanner coverage and shared feed lineage. Consensus is not proof and disagreement is not false positive.
- Exploitability: KEV, EPSS probability/date, exposure, reachability, prerequisites, runtime evidence and unknowns. Absence of evidence is not evidence of absence.
- Impact: asset criticality, data sensitivity, privilege, lateral movement, availability and blast radius; distinguish observed from inferred consequences.
- Priority: explainable policy combining the above, with explicit overrides, missing-data handling and audit trail. Never downgrade solely for lack of scanner agreement.

## Report levels
1. Executive: urgent risks, affected business services, top corrective actions, trend, coverage caveats.
2. Operations: grouped fixes, owner, due date, affected assets, validation and rollback status.
3. Technical: CVE, package/version/path, scanner observations, advisory sources, disagreement explanation, exposure, risk rationale and remediation evidence.
4. Audit: immutable snapshot identifiers, policy version, feed timestamps, exceptions, approvals and scan errors.

Support HTML/PDF summaries, CSV/JSON detailed exports, SARIF where applicable; exports honor authorization and redact secrets. Scope and counting definitions must appear in every report. Provide accessible charts, printable layouts and no mandatory external AI. Show verified false positives separately from unresolved disagreement, accepted risk and low priority. Include evidence for closure and reopen on regression.

## Acceptance criteria
- Mixed workload scopes and application filters produce reproducible deduplicated counts.
- Scanner agreement never suppresses single-source findings.
- Missing/failed coverage remains visible at every summary level.
- Every priority has a human-readable rationale and traceable evidence.
- Summary counts reconcile with drill-down and export.
- Tenant boundaries and RBAC enforced on queries and exports.
- Synthetic fixtures test alias collisions, duplicate observations, shared feed correlation, stale snapshots, disputed findings and remediation regressions.
