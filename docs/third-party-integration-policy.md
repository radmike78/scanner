# Third-party integration policy

Initial upstream repository license metadata reviewed 2026-12-11. This is not release clearance. Verify exact pinned source, notices, dependencies, rules, databases, trademarks and redistribution terms before shipping.

| Upstream | Reported license | Initial integration policy |
|---|---|---|
| aquasecurity/trivy | Apache-2.0 | Optional CLI or reviewed library |
| anchore/grype | Apache-2.0 | Optional CLI |
| anchore/syft | Apache-2.0 | Optional CLI or reviewed library |
| falcosecurity/falco | Apache-2.0 | Separate sensor; review kernel components and rules |
| OpenSCAP/openscap | LGPL-2.1 | Separate executable; review redistribution and relinking obligations |
| gitleaks/gitleaks | MIT | Optional CLI; redact secrets |
| VirusTotal/yara | BSD-3-Clause | Optional engine; review rules separately |
| Cisco-Talos/clamav | GPL-2.0 | Optional external executable; no linking into proprietary core |
| libguestfs/libguestfs | GPL-2.0 repository metadata | Isolated external worker; review per-component licenses |
| open-policy-agent/opa | Apache-2.0 | Optional policy engine |
| protectai/modelscan | Apache-2.0 | Isolated model worker |
| NVIDIA/garak | Apache-2.0 | Optional authorized AI testing worker |
| Azure/PyRIT | MIT | Optional authorized AI testing worker |
| sigstore/cosign | Apache-2.0 | Optional signature verifier |

No automatic download or redistribution until a version-specific review is recorded. Preserve notices and provide corresponding source where required. Process separation is not a blanket exemption from copyleft. Do not incorporate noncommercial content, proprietary rules or restricted feeds without permission. Maintain a release SBOM and third-party notices. Obtain legal review before commercial distribution.
