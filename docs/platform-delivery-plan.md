# Modular platform delivery

Keep the current CLI working. One product, independent collectors, shared evidence and remediation. Default UI asks "What are you looking to do?" with Scan a workload, Review risks, Verify a fix, and Check compliance. Search must work offline without AI. All tools is secondary navigation. Show availability and prerequisites, never fake results.

## Delivery gates
- [ ] Baseline CI, dependency review, fuzz tests, release provenance, fix reachability and verifier failure handling.
- [ ] Container: Java/.NET and additional ecosystems, SBOM, secrets, malware, config, caching, benchmark precision/recall.
- [ ] Remediation: isolated builds, bounded execution, regression tests, rollback, human approval, fleet fix grouping.
- [ ] Kubernetes: operator, RBAC, exposure, admission, runtime sensors, CIS/STIG, multicluster.
- [ ] Infrastructure: Linux/Windows inventory, snapshots, SSH/WinRM, vendor advisories, VMware/Nutanix/KubeVirt adapters.
- [ ] AI: GPU and dependency inventory, model provenance, isolated artifact analysis; optional authorized external testing.
- [ ] Enterprise: identity, tenancy, audit, scheduling, workers, history, API, reporting, offline signed updates.
- [ ] Release: independent security review, real infrastructure tests, reproducible comparisons, license clearance.

Every engine must report unsupported, incomplete and failed separately from clean. No automatic production remediation. No mandatory telemetry. Use synthetic fixtures in tests; do not commit customer data or secrets. No claim of federal certification without applicable external authorization.
