# Plan of attack

Finding vulnerabilities is the easy part. Every scanner finds something, no two
find the same things, and none of them say what to do first. `krino plan` is the
part that does: it turns findings into a short, ordered list of changes, and for
each one answers the questions a person deciding what to do actually has.

| Question | Where the answer comes from |
|---|---|
| What do we fix first? | Urgent actions first, then CISA's SSVC decision, exploitability here, then the deadline |
| Is anyone exploiting it? | CISA KEV, CISA's own SSVC assessment in the CVE record, CVSS v4 exploit maturity, exploit-tagged references |
| Can it be exploited *here*? | Whether the vulnerable code is in the program, and the attack's conditions checked against this deployment |
| What happens if it is? | The weakness type (CWE), the CVSS impact, and what this image and its workloads hand an attacker next |
| Do the scanners agree? | Other scanners' reports reconciled, with each difference explained |
| Can we trust where it came from? | Signatures, provenance attestations, SBOMs, and whether the OS and toolchains are still supported |

Every answer says what it rests on. Where Krino had no evidence it says so, and
takes the cautious value rather than the reassuring one.

Both `krino plan` and `krino urgent` use the same `--epss-threshold` (zero disables the EPSS trigger), `--internet-window`, `--internal-window` and `--max-lane` settings. The shorter applicable deadline wins. An acknowledgement does not stop the clock. A mitigation or unexpired acceptance applies only to its own finding. VEX eligibility checks are structural. Authenticate vendor material separately before trusting it.

## Why this is needed

The research is consistent on three points.

**Scanners disagree, a lot.** In a 2025 study of five container scanners, only
3.4% of findings were reported by all five, and the two closest agreed on about
69% ([arXiv 2503.14388](https://arxiv.org/abs/2503.14388)). A SCAM 2024 study of
927 images found Trivy and Grype reported the same number of vulnerabilities for
only 15.3% of them, with over 60,000 severity disagreements. A study of Docker
Hub images found two-thirds of findings came from only one scanner. Most of the
difference has known causes — distro backports, NVD product-name (CPE) matching,
feed timing, packages one tool inventories and another does not — so the useful
output is an explanation of each difference and one answer, not the union.

**Severity is not priority.** CVSS describes how bad a flaw could be in general.
Whether it matters to you depends on whether it is being exploited, whether an
attacker can reach it in your deployment, and what it would give them there.
CISA's [Stakeholder-Specific Vulnerability Categorization](https://www.cisa.gov/ssvc)
(SSVC) is built on exactly those questions, and US federal agencies use it.

**The same flaw is harmless in one pod and a breach in another.** What decides
it is the "toxic combination": reachable from the internet, an exploitable flaw,
a privileged identity, and sensitive data. In Kubernetes the bridge from one
container to the rest of the cluster is the pod's service account.

## How a plan is built

```
krino scan IMAGE --output scan.json
krino plan --bundle scan.json
```

1. **Enrich.** At scan time each CVE's record is read from the CVE service:
   the CWE, the CVSS vector, exploit-tagged references, and — since 2024 —
   CISA's own SSVC assessment from its "vulnrichment" container. Records are
   cached in `--db`, so offline scans can carry them.
2. **Read the image.** The scan records the ports the image declares, its
   start-up command, whether it ships a shell, a package manager, download
   tools or setuid programs, and the Go programs inside it with their modules
   and function names.
3. **Check the code.** For Go programs, each advisory's vulnerable functions are
   looked up in the program's function-name table, including functions the
   compiler inlined. The Go linker drops every function nothing can call, so if
   none of them is there the flaw is not reachable in that program.
4. **Brief each finding** (`krino brief` shows one in full): what kind of flaw,
   whether it is exploited anywhere, whether it is exploitable here, what an
   attacker would get, and the SSVC decision with each input's source.
5. **Group into actions.** Findings closed by the same change become one action:
   one rebuild on a patched base image takes every distro fix at once; one Go
   module upgrade closes all its CVEs; an unfixed package is one action that
   says "remove it if you can, contain it if you cannot". An unfixed group can join the watchlist only if all members are
   SSVC Track and none has an urgent score or a fast-lane entry. Keep the
   original SSVC result visible. An urgent mitigation uses the earlier of
   the applicable SSVC, Act and fast-lane deadlines.
6. **Order and date them.** By urgency, then SSVC decision, then overdue, then exploitability
   here, then deadline, findings closed, and change risk.
7. **Set aside what does not apply,** with the reason, ready to publish as VEX.

## The decision: SSVC

Krino uses CISA's decision table exactly as published (CISA Coordinator v2.0.3,
from the CERT/CC SSVC repository); a test checks all 36 rows against CISA's CSV.

| Input | Taken from, in order |
|---|---|
| Exploitation (none, PoC, active) | KEV listing → CISA's assessment → CVSS v4 `E` → exploit references; evidence of exploitation always wins over an older "none" |
| Automatable (yes, no) | CISA's assessment → CVSS v4 `AU` → inferred: network, low complexity, no privileges, no user interaction |
| Technical impact (partial, total) | CISA's assessment → the weakness class (code execution, backdoor, privilege escalation are total) → inferred from CVSS (high confidentiality and integrity) |
| Mission and well-being (low, medium, high) | The `krino.dev/mission` label on a workload → `--mission` → assumed medium |

Assumed values are marked, and the plan lists how many findings rest on each
assumption. Unknown automatability and impact are assumed in the cautious
direction (yes, total).

Deadlines follow CISA's wording for each outcome and can be changed:

| Decision | CISA's meaning | Default window |
|---|---|---|
| Act | Remediate as soon as possible | 72 hours; 24 hours if internet-facing |
| Attend | Sooner than standard timelines | 14 days |
| Track* | Standard timelines, watch closely | 45 days |
| Track | Standard timelines | 90 days |

A finding in the 24-hour fast lane keeps the fast lane's deadline when it is
sooner, including CISA's own KEV due date.

## Exploitable here?

Each brief runs these checks and shows the result of each (met, not met, unknown):

| Check | Met when | Not met when |
|---|---|---|
| Vulnerable code | A runtime agent saw it run, or the vulnerable function is in the program | The function is not in the program; the package is kernel code in a container image |
| Attack path | Network attack and a workload is reachable from the internet or the cluster | Network attack and nothing running it is reachable; local attack (needs a foothold); physical access |
| Privileges needed | None | An administrative account in the affected program |
| User action | — | Shown as unknown: someone must open a file or follow a link |

The verdict is **yes**, **likely**, **possible**, **unlikely** or **no**.

Only two things produce **no**, because a "no" is published as VEX and travels
into other people's decisions:

- **The vulnerable function is not in the program**: Krino's own static
  evidence, with the functions and programs named (`vulnerable_code_not_present`).
- **The package is kernel code in a container image**: containers run on the
  host's kernel (`vulnerable_code_not_in_execute_path`). Kernel flaws are the
  node's to fix; reporting them once per image multiplies one node finding by
  every image.

A CVSS vector saying "physical access" lowers a finding but never excludes it:
that is someone else's opinion, and Krino does not publish other people's
opinions as its own evidence.

We checked the static evidence against Google's `govulncheck` on a real
program (node-exporter 1.6.0). Every flaw `govulncheck` found reachable was
either present in Krino's check or, where the advisory names no functions,
left as unknown. None was wrongly reported absent.

## What happens if it is exploited?

The brief states, in a sentence a manager can read, what the flaw gives an
attacker (from the CWE, or from CVSS impact when there is none) and what this
deployment adds:

- the program runs as root (an image that sets no user runs as root);
- a shell, a package manager, or download tools are present;
- setuid programs offer a route to root;
- the workload is privileged, shares the node's namespaces, mounts node
  directories or adds strong capabilities;
- Secrets are mounted or injected (names only; Krino never reads them);
- the service account can read Secrets, start workloads, exec into pods, grant
  itself permissions, impersonate, mint tokens or reach the kubelet — and
  whether its token is mounted at all.

It also says what limits the damage, such as no shell, a non-root user, or a
powerful service account whose token is not mounted.

## Cluster context, without cluster access

```
kubectl get pods,deployments,statefulsets,daemonsets,services,ingresses,serviceaccounts -A -o json > workloads.json
kubectl get roles,rolebindings,clusterroles,clusterrolebindings -A -o json > rbac.json
krino plan --bundle scan.json --k8s workloads.json --k8s rbac.json
```

Pods are matched to the image by digest (or by reference for controllers).
Exposure comes from Services, Ingresses, OpenShift Routes and Gateway API
HTTPRoutes. Krino itself needs no access: an administrator exports the
objects. For the operator to read RBAC on its own, an administrator applies
`deploy/grants/rbac-read`; it is read-only and is not part of the base install.

## When scanners disagree

```
krino plan --bundle scan.json --import trivy.json --import grype.json
```

Trivy JSON, Grype JSON and SARIF are read and mapped onto Krino's own package
keys. Each finding is then marked confirmed, majority, resolved or contested,
with the reason:

- **NVD-only match on a distro package:** the classic backport false positive.
- **Feed timing:** the advisory is new and the quiet engine is behind.
- **Not inventoried:** the other tool found a package Krino's inventory does not
  have (a jar, a binary). That is a coverage difference, not a disagreement.
- **Different fixes:** each engine's fix version is kept, and the plan uses the
  one from the source closest to the package's maintainer.

Only unexplained differences are left for a human.

Run against Trivy 0.76.2 and Grype 0.122.0 on Microsoft's .NET runtime-deps
8.0.0 image, the three agreed on 467 findings. Every finding only the other
tools reported was a Debian `TEMP-` placeholder, and the three named the same
fix wherever they overlapped. That comparison also found three bugs in Krino's
own matcher; see [scanning.md](scanning.md).

## Supply chain and lifecycle

At scan time Krino looks in the registry for cosign signatures, attestations and
SBOMs; OCI referrers (Sigstore bundles, in-toto statements); and BuildKit
provenance and SBOM attestations. A signature that is found is reported as
**found, not verified** until you say whose signature to expect:

```
krino provenance IMAGE --signed-by 'https://github.com/org/repo/.*' --signed-by-issuer https://token.actions.githubusercontent.com
```

Verification is delegated to `cosign`, the Sigstore reference client, against
the image digest, never a tag. Checked with cosign 3.1.4 on a Chainguard image:
the right signer verifies, and a wrong one fails with the identity that actually
signed it. Run the same check on a new base image before a
rebuild moves to it.

Support status comes from endoflife.date for the OS release and for the Go
toolchain that built each program. An unsupported platform is called out on its
own line, because every flaw found in it from now on will have no fix.

Malicious-package records (OpenSSF, `MAL-` ids in OSV) become supply-chain
findings with no upgrade, decided as Act.

## In a pipeline

| Gate | Fails when |
|---|---|
| `--fail-on act` (or `attend`, `track*`) | An unacknowledged action is at or above that decision; also when a malicious package is found |
| `--fail-on-overdue` | Any action is past its deadline |
| `--fail-on-unsupported` | An OS release or toolchain is past the end of security support |
| `--fail-on-unsigned` | An image's signature was not verified |

As with `scan` and `triage`, `--fail-on` also fails when part of the inventory
could not be read, unless you pass `--allow-gaps`. An image that was not fully
scanned has not passed.

`--format markdown` writes the plan for a ticket or pull request.
`--vex FILE --vex-author NAME` writes an OpenVEX document that meets CISA's VEX
minimum requirements: every not-affected statement has a justification and an
impact statement, and every affected one an action statement.

## Limits

- Static code presence works for Go programs only. Other languages fall back to
  the version match, shown as "unknown".
- "Present" means callable, not called. Only a runtime agent can say a function
  actually ran, and the agent is not built yet.
- Exposure needs the cluster objects. Without `--k8s`, exposure is unknown and
  the brief says what the image declares.
- Aggregated ClusterRoles are read as exported; aggregation is not re-computed.
- Debian `TEMP-` issues (tracked before a CVE exists) are not in Krino's
  advisory data. They show up only when another scanner's report is imported,
  where they are explained.
