# Defensive intelligence and AI research

The [release matrix](release-readiness.md#kubernetes-product-sequence) owns implementation status. This research register defines review questions. No new service, external data sharing, benchmark score or dependency is approved here.

## Evidence and ownership

Registry research inputs now include time-stamped repository and tag observations, platform manifest and optional index identities, reported scope and selected scanner coverage. Treat labels, names, registry metadata and offline exports as untrusted. Require an independent workload-to-digest binding before inferring runtime use, service permissions, exposure or consequences. Missing coverage and mutable tags cannot support absence claims. Keep these records out of model requests. No model integration or new data transfer is enabled.

Threat analysts should review vendor advisories, OSV, CWE, ATT&CK, ATLAS, CISA KEV and SSVC, EPSS, CVSS, VEX, Kubernetes, NIST and OWASP guidance on each feed or policy change. For AI trends, triage Google Threat Intelligence Group, Microsoft Digital Defense Report, Anthropic and OpenAI research, CISA, MITRE and independently corroborated incident reporting monthly and on material updates. The cadence is proposed. No monitoring job is active for these publications.

Record publisher, canonical source, version or digest, rights, observed and verified dates, confidence, reviewer, expiry and superseding evidence. Label documented incidents, vendor observations, benchmark results and hypotheses separately. Track AI-assisted discovery, exploitation trends, orchestration and malware as intelligence signals. Evaluate defensive detection, investigation, recommendations and remediation research without executing exploit payloads or importing unreviewed tools.

For each affected component, join exact versions and advisory aliases to root cause, applicable configurations, known activity, public availability signals, exposure, runtime usage and controls. Model permissions, identities, data access, reachable dependencies and business criticality independently. Keep severity, likelihood, applicability, urgency, confidence, disruption and residual exposure separate. Absence from KEV establishes no safety claim.

Each expandable consequence must identify the specific application, affected capability, supporting sources and unknowns. Label it supported, conditional, restricted by verified controls, unverified or non-applicable. Explain confidentiality, integrity and availability separately. Application access alone cannot establish host access. Require audited reasons and reassessment triggers for exclusions. Where no patch exists, compare network segmentation, access restriction, least privilege, disabling affected features, component removal, admission controls, credential protection, monitoring and vendor workarounds. Test Falco, NetworkPolicy, Kyverno and Gatekeeper compatibility before proposing integrations. Keep mitigations open.

## Integration review register

Initial review on 2026-12-17 checked the README and LICENSE of SAFE and VulnBump through GitHub. Other entries are leads supplied for evaluation. Unknown rights block reuse. Verify maintainers, pinned revisions, dependencies, terms, commercial distribution and security support with product security and counsel before adoption.

| Project | Capability and maturity evidence | License or rights | Krino opportunity and required validation |
|---|---|---|---|
| [Open Secure AI Alliance](https://secureaialliance.org/) | Collaboration lead, participation terms unverified | Review membership and disclosure rules | Evaluate incident taxonomy. Require tenant consent and redaction before any sharing. |
| [SAFE](https://github.com/OpenSecureAIAlliance/wg-safe) | Steering-approved working group per README, confidential incidents and near misses | CC BY 4.0, LICENSE blob da6ab6cc8f333d7e89a99812866df8f24374d47c. No assumed incident data rights. | Cross-reference control categories with attribution. Review confidentiality, obligations and withdrawal before membership. The review framework's control layers are used, with attribution, to lay out the AI workload security review in `krino assess` ([ai-security.md](ai-security.md)). No membership, and nothing is reported to SAFE. |
| [VulnBump](https://github.com/snyk-labs/snyk-vulnbump) | Published repository benchmark for dependency updates with build and test checks | Apache-2.0, LICENSE blob 7a8cedb10c6058b9773ad8e54e177a904ea7e6e8. Review each fixture and upstream license separately. | Compare dependency qualification criteria. Reproduce allowed cases in isolated labs and check label leakage. |
| [DARPA AIxCC](https://www.aicyberchallenge.com/) | Challenge research lead | Per-project and corpus rights unknown | Study independent regression evaluation. Verify reproducibility and relevance before adopting metrics. |
| [Daybreak](https://openai.com/index/daybreak-securing-the-world/) | Vendor research lead | Access and usage terms unverified | Assess defensive review methods against held-out cases and privacy policy. |
| [Project Glasswing](https://www.anthropic.com/project/glasswing) | Vendor research lead | Access and usage terms unverified | Review assurance claims and independently reproduce permitted comparisons. |
| [OWASP GenAI](https://genai.owasp.org/) | Guidance lead | Verify each edition and attribution | Map prompt injection, tool misuse and supply-chain controls to negative tests. |
| Agent Baseline | Candidate agent controls, project identity unresolved | Unknown | Confirm canonical publisher and version before mapping permissions and revocation. |
| NVIDIA Model Risk Bench | Candidate evaluation suite, revision unverified | Dataset and model use unresolved | Confirm project, hardware, data rights and repeatability before comparing model risks. |
| NIST AI Agent Standards Initiative | Standards research lead | Verify each publication and incorporated material | Track draft versus final guidance on identity, authorization and audit. No certification claim. |

## Governance and comparison protocol

Reuse the read-only assistant and bounded evidence context. Threat, vulnerability, risk, defense, remediation and assurance analysis are optional roles. Support administrator-selected OpenAI, Anthropic, Gemini, NVIDIA-compatible, approved open-weight, hosted or disconnected inference only after separate evaluation. Keep deterministic operation available with AI off. Require tenant and task authorization, separate identities, capability and data allowlists, budgets, sandboxing, default-deny egress, cancellation, revocation and redacted audit. Treat all document and model text as untrusted. Validate output against actual source references. Never send customer content externally without authorization. No model may change policy, run arbitrary commands, reach production, publish artifacts, deploy or certify closure.

Proposed benchmark allocation sums to 200 distinct primary cases. Independently adjudicate 30 applicability, 30 scanner disagreement, 25 backport or false-positive, 25 Kubernetes exposure, 25 consequence, 20 mitigation, 25 repair and functionality, and 20 AI workload or agent cases. No validated count or performance result is claimed here.

Freeze artifact, environment, scope, source and feed digests, test suite and reviewer decisions before comparison. Use identical blinded cases for deterministic and optional AI-assisted runs. Separate ambiguous cases and abstentions. Report denominators, TP, TN, FP, FN, precision, recall, false-positive and false-negative rates, erroneous suppression, unsupported claims, classification and priority agreement, fix effectiveness, preserved functionality and authorization violations. Record ingestion-to-action and time-to-verified-repair distributions, token and scanner costs, CPU, memory, storage, network and failures. Reject cross-tenant disclosure, unauthorized actions and unsupported closure. Independent reviewers must agree thresholds before trials. Synthetic regression evidence cannot enter the adjudicated count.

### Evidence intake for blind review

These two candidate records reuse the [disposable certifi trial](../deploy/automation/lab/README.md). They are awaiting independent adjudication. Both share an artifact pair and must stay in the same data split. Neither contributes to the 200 accepted cases. Separate the reference answers from model inputs.

| Candidate | Category | Public advisory | Question for independent review |
|---|---|---|---|
| CERT-01 | Applicability | [CVE-2024-39689](https://github.com/certifi/python-certifi/security/advisories/GHSA-248v-346w-9cwc) | Which exact trust stores contain the identified certificate, and which client actually uses that store? |
| CERT-02 | Functionality and recovery | [CVE-2026-144304](https://github.com/advisories/GHSA-6q48-6c7w-9gw2) | Does the candidate remove the affected anchor, preserve required trust paths and recover the original lab state? |

Freeze these [wheel hashes](../deploy/automation/lab/build.sh) and the independent reviewer’s advisory snapshot before judging either case. Baseline 2024.6.2 has SHA-256 `ddc6c8ce995e6987e7faf5e3f1b02b302836a0e5d98ece18392cb1a36c72ad56`. Candidate 2026.11.20 has SHA-256 `7422df25243767b9877031a2248cb14d09ddac9beee846f4cef3d5c9191d488f`. Retain separately measured certificate fingerprints, active trust configuration, service results and recovery under authorized custody. Require independent reviewer identity, source rights, dates, signed decision and rationale before admission. Exclude the synthetic placement suite and deliberately induced health failure from empirical accuracy counts.

## Public explanation candidates

Use the [public intake test](intelligence-explanations.md#repeatable-checks) to capture record revisions. The following are candidates for blind review in the 200-case protocol. No case has an independent label from this exercise. Count the existing certifi case only once.

| Public CVE records | Independent question |
|---|---|
| 2021-44228, 2022-22965, 2024-3400 | Are logging, packaging or gateway prerequisites explained accurately without assuming local exploitation? |
| 2021-4034, 2024-27198, 2023-22515, 2025-29927 | Does the explanation distinguish local permissions, identity verification and access checks? |
| 2014-0160, 2023-44487, 2024-21626 | Does the reasoning distinguish memory disclosure, service interruption and runtime isolation? |
| 2024-3094, 2024-39689 | Are source archive provenance and trust-store selection independently established? |
| 2024-6387 | Does the assessment distinguish upstream versioning from Debian's [DSA-5724-1](https://www.debian.org/security/2024/dsa-5724) fix in 1:9.2p1-2+deb12u3? |

Freeze each CVE Program record and applicable vendor references. Have separate application and security reviewers adjudicate conditions, consequence boundaries, action timing, interim restrictions and readability. Vary exposure, data access and criticality while holding the package constant. Include stale, hostile and conflicting inputs and an unavailable repair. Reviewers must distinguish missing fix evidence from a confirmed lack of a fix. Record unsupported claims and compare explanations without showing the reviewers system output first.

## Scoring the repair review offline

Use the private scorer after independent review. Preserve all referenced files locally in an owner-only directory, named by lowercase SHA-256. The trusted custodian independently verifies signatures, reviewer separation, rights, evidence source independence, dates and case provenance **before** pinning either input. The scorer checks the supplied pins, artifact bytes and consistency. It cannot authenticate a reviewer by a name, validate a signature within an opaque decision file or prove that an experiment actually occurred. Only an independently accepted corpus counts toward the target.

```sh
python3 -IB scripts/scanner_benchmark.py --remediation reference.json "$REF_PIN" review.json "$GRADE_PIN" "$EVIDENCE"
```

Use the exact field names in [the private scorer](../scripts/scanner_benchmark.py) and [inert contract tests](../scripts/test_scanner_benchmark.py). Supply two private JSON files. File pins cover exact bytes. Internal links use the scorer's canonical JSON digest. Dates are UTC Unix seconds.

1. Freeze the adjudicator, timestamp, primary category, case ID, real documented or controlled origin, artifact and environment digests, advisory, component, version, evidence and signed decision digests. An advisory on the same component, version, environment and artifact cannot count twice.
2. A separate operator captures Krino's response for each blinded case. A third reviewer grades the exact response against the frozen reference. Keep the reviewer's rationale, sources and signature in the signed grade. Pin the complete grade set independently. Never upload private reports or decisions to public CI.
3. Use correct, incorrect, abstained, ambiguous or not_applicable for each dimension. Agreement divides correct by correct plus incorrect. Empty denominators return null. Unresolved cases are reported separately and do not reduce category quotas. A scored incorrect response contributes to the error count. Reaching a quota cannot certify accuracy or authorize production.
