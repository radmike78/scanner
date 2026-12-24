# What the market is still asking for

A survey of what practitioners, reviewers and regulators say is missing from
the tools in this category, checked against what Krino actually does. Sources
are listed at the bottom; dates matter here, because two of these became
obligations this month.

## Closed by this survey

### 1. Nobody owns the findings

The recurring finding across vulnerability-management writing is not that teams
picked the wrong scanner. It is that findings live in a security platform while
the engineers who could fix them live in an engineering platform, so results sit
in a queue with no owner, duplicated across rescans, carrying conflicting
severities. "The right scanner with nobody accountable" is the failure mode.

Krino had no concept of an owner at all — the interface mockup showed owners
that the code could not produce. [`pkg/owner`](../pkg/owner) now resolves them
(declared annotation first, then namespace map, then service account, then image
label, each assignment recording *which rule decided it* and whether it was
declared or guessed), stamps deadlines **from the action bucket rather than the
severity**, halves them for internet-facing workloads, and routes work grouped
by *fix*: three CVEs closed by one upgrade is one ticket with a key stable
across rescans, so a rescan folds into the existing ticket instead of opening a
second one. Unowned work is surfaced first rather than hidden.

### 2. Consuming VEX but never producing it

Everyone reads VEX. Almost nobody helps you publish it — and as of **11
September 2026** that is no longer optional for anyone shipping software into
the EU: CRA vulnerability-reporting duties are in force, with actively exploited
vulnerabilities reportable to ENISA within 24 hours, and SBOM-in-technical-
documentation following in December 2027.

[`pkg/vex`](../pkg/vex) emits OpenVEX. The differentiated part is the evidence:
a `vulnerable_code_not_in_execute_path` claim here is not a code review and a
hope, it is *"instrumentation watched this workload for 45 days with no dropped
events and never saw this component load"*, with the window written into the
impact statement so a reader can judge the claim rather than trust it. The
honesty rules are stricter than for internal triage, because these statements
travel to other people's risk decisions: no `not_affected` from an unobserved
asset, a lossy window, a learning agent, or a window under 30 days; vendor
statements are relayed with attribution rather than re-authored; and nothing is
silently omitted, because silence reads as an answer.

## Still open, in the order I would build them

### 3. Admission control — registry scanning is too late (built: see [admission.md](admission.md))

The gap everyone names: an image passes CI, sits in a registry, and a CVE lands
on it afterwards. By the time a registry scan fires, a deployment may be in
flight. A validating admission webhook that refuses images whose most recent
scan carries act-now findings — with break-glass, and with *unscanned treated
as unknown rather than clean*, the same rule this codebase applies everywhere
else — is the missing enforcement point. The operator API already has the
objects; this is a webhook and a decision function.

### 4. Re-evaluate stored SBOMs when the data changes, not on a cron

The same gap from the other side, and it also answers the speed complaint
(Grype is 30–40% faster than Trivy on image-only scans; running three engines
multiplies that). If SBOMs are stored per layer digest, a feed update can
re-match everything without re-pulling a single image. Nightly rescans become
unnecessary; "this image became vulnerable four minutes ago" becomes possible.
`pkg/feed` already tracks exactly when each source changed.

### 5. AI model artifacts

Container images increasingly ship model weights, and pickle-format models
execute code on load. No mainstream container scanner inventories them. Worth
doing — with an honest caveat that dedicated model scanners have documented
bypasses (a 2026 preprint reports a 63% evasion rate across ten scanners), so
the defensible product is *inventory and format risk* (pickle is unsafe by
design; SafeTensors and GGUF are not) rather than a claim of detection.

Done on those terms: see [java-and-ai.md](java-and-ai.md) and
[ai-security.md](ai-security.md).

### 6. Malware, and better secret detection

Grype does no secret scanning at all; Trivy's is regex and keyword rules rather
than the entropy checks and credential validators a dedicated tool runs. Neither
looks for backdoors or miners. The finding model already has the categories;
the engines are missing.

Done, within limits that are written down: see
[credentials-and-harm.md](credentials-and-harm.md). Credentials are found by
each provider's own key format, in files a later layer deleted, and in the
image's environment and build history. Signs of harm are a short fixed list,
not an antivirus.

### 7. Our own supply chain

In March 2026 the Trivy GitHub Action was compromised: a leaked token, an
incomplete rotation, and force-pushed version tags pointing at malicious
commits. This project wraps that ecosystem, so: pin every action by digest,
verify engine binaries by signature before use, sign our own releases, and never
float a tag.

### 8. Time to first useful state

Reviewers put Prisma Cloud at 6–12 weeks to a first useful state and Aqua at
"complex initial setup requiring skilled resources", while agentless tools
connect in days. Krino's install should be honest about this: agentless registry
scanning useful in an hour, agent later, enforce after its learn window.

### 9. Results in etcd

`trivy-operator` stores every report as a CRD, which is convenient until a large
cluster's reports are in etcd. Krino's `Scan` status is deliberately a summary
with a `bundleRef` pointing elsewhere, and that boundary should be enforced with
a size budget rather than left as an intention.

## Deliberately not chasing

**Runtime reachability as a differentiator.** It was one in 2024. In 2026 Sysdig,
Upwind, Oligo, Wiz and others all sell it for containers, with "90%+ noise
reduction" as standard copy. What remains genuinely unserved is the *combination*:
one asset model that treats containers and VMs alike, Windows included, plus the
fix-verification loop that proves the remediation before it merges. That is the
line to lead with, not reachability on its own.

**Being another aggregator.** Ticketing integrations matter, but "we sync to
Jira" puts this next to DefectDojo. The defensible framing is that the ticket
is one *fix* with a compatibility verdict and a tested candidate image attached.

## Sources

- [Trivy vs Grype 2026](https://lucaberton.com/blog/trivy-vs-grype-2026/) and [Trivy alternatives 2026](https://appsecsanta.com/sca-tools/trivy-alternatives) — feature gaps, speed, secret-scanning limits, the March 2026 trivy-action compromise
- [Container vulnerability scanning in CI/CD](https://www.systemshardening.com/articles/cicd/container-vulnerability-scanning-ci/) — registry-time scanning arriving after deployment; unfixable-CVE build failures teaching teams to disable scanners
- [Blocking vulnerable images with admission controllers](https://oneuptime.com/blog/post/2026-02-20-kubernetes-image-scanning-admission/view) — deploy-time enforcement as the missing gate
- [Turning findings into tickets](https://northstar.io/blog/vulnerability-exposure-findings-to-servicenow-jira-tickets/) and [remediation SLAs in 2026](https://dev.to/instasla/how-to-define-and-enforce-vulnerability-remediation-slas-in-2026-4pb2) — ownership routing, duplicate tickets, the handoff gap
- [EU CRA compliance guide](https://www.mend.io/blog/eu-cyber-resilience-act-compliance-guide/), [Anchore on CRA SBOM requirements](https://anchore.com/sbom/eu-cra/), [VEX for CRA](https://craevidence.com/blog/cra-vex-vulnerability-exploitability-guide) — the 11 September 2026 reporting duty and the December 2027 SBOM deadline
- [Hugging Face malicious models, PickleScan and SafeTensors](https://www.stingrai.io/blog/clean-model-scan-not-safe-picklescan-safetensors) and [On the (In)Security of Loading Machine Learning Models](https://arxiv.org/pdf/2509.06703) — model-format risk and scanner evasion rates
- [Oligo: container security tools 2026](https://www.oligo.security/academy/container-security-tools-key-categories-and-12-tools-to-know-in-2026) and [ASPM/CNAPP/runtime reachability compared](https://securityopswire.com/cloud-native-application-security-tools/) — how crowded runtime reachability has become
- [Aqua vs Prisma vs RHACS](https://www.peerspot.com/products/comparisons/aqua-cloud-security-platform_vs_prisma-cloud-by-palo-alto-networks_vs_red-hat-advanced-cluster-security-for-kubernetes) — setup complexity, time to first value, alert tuning burden
- [Trivy Operator docs](https://trivy.dev/docs/latest/tutorials/kubernetes/cluster-scanning/) — reports as CRDs in etcd
