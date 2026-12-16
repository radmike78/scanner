# Architecture

The [container lab](image-qualification.md) isolates signed plan issuance, a local rootless build worker, evidence recording and offline review. It shares the coverage-v2 importer, qualification classifier and pinned Cosign verifier with existing workflows. Candidate decisions never authorize deployment.

See the [proposed assessment and governed remediation architecture](governed-remediation.md), [package audit](assessment-gap-analysis.md) and [integration roadmap](release-readiness.md#integration-roadmap). The release matrix distinguishes available behavior from design targets.

Three engines share one shell. They have genuinely different shapes, and
pretending otherwise is how tools in this space end up with a container-shaped
schema that VMs never fit into.

## 1. Vulnerability scanning (static)

Inventory → SBOM → match.

- **Containers:** pull over the OCI distribution spec, walk layers, read package
  databases (apk, dpkg, rpm) and language manifests (`package-lock.json`,
  `go.sum`, `requirements.txt`).
- **Linux VMs:** mount the disk read-only via libguestfs and read the same
  package databases.
- **Windows:** a separate extractor family — registry hives, CBS servicing
  state, WinSxS component versions, MSI/uninstall keys. See
  [windows.md](windows.md).
- **SBOM as the intermediate format** (CycloneDX or SPDX) so inventory is
  decoupled from matching.

## 2. Configuration auditing (static)

Policy as code, so rules are data rather than compiled logic: CIS Docker and
Kubernetes benchmarks, Dockerfile smells, K8s manifest checks (privileged,
hostPID, missing limits), and OpenSCAP/SSG content against CIS OS benchmarks for
VMs. Secret scanning — entropy plus regex over layer filesystems — belongs here
too.

## 3. Runtime risk (dynamic)

An agent on the host. eBPF on Linux, ETW on Windows nodes, and an in-guest agent
if guest-level VM visibility is ever in scope. The agent emits observations; all
detection lives in the control plane. See [agent.md](agent.md).

## What gets wrapped, and what gets built

The parts worth rebuilding are engineering problems. The parts not worth
rebuilding are data-curation problems, and those take years to get right:
Alpine backporting patches without bumping versions, RHEL CPEs that do not line
up with NVD's, Java fat-jars that hide their coordinates, tens of thousands of
lines of curated SCAP XML.

**Wrapped as libraries, not shelled out to:**

| Concern | Dependency |
| --- | --- |
| SBOM extraction | `syft` |
| Vulnerability matching | `grype`, with `grype-db`/`trivy-db` as the feed |
| OS benchmark content | OpenSCAP + SSG |
| eBPF loader and verifier plumbing | `cilium/ebpf` (own probes, not own loader) |
| Go reachability | `govulncheck`'s symbol-level analysis |

**Built here, because nobody ships it:**

1. **Static↔runtime correlation** ([../pkg/correlate](../pkg/correlate))
2. **The unified asset model** ([../pkg/asset](../pkg/asset))
3. **Prioritization that isn't CVSS** ([../pkg/prioritize](../pkg/prioritize))
4. **Multi-engine consensus** ([../pkg/consensus](../pkg/consensus))
5. **A grounded assistant** ([../pkg/assistant](../pkg/assistant))

## Data flow

```
   registry / local store / proc root / libguestfs / registry hive
                              |
                              v
                        inventory (SBOM)
                              |
     +------------------------+------------------------+
     |                                                 |
  matching engines (grype, trivy, govulncheck)     policy engine
     |                                                 |
     +--------------------+----------------------------+
                          v
                    consensus merge          agents (eBPF / ETW)
                          |                        |
                          |                   event batches
                          v                        v
                       +--------- correlation ---------+
                                     |
                              prioritization
                                     |
                +--------------------+-------------------+
                v                    v                   v
             SARIF / JSON      terminal report     assistant pack
```

Everything downstream of inventory is a pure function of its inputs, which is
why the pipeline can be tested end to end from a JSON bundle with no cluster
([../pkg/bundle](../pkg/bundle)).

## Boundaries that matter

**The agent never decides anything.** It ships observations. A bad detection
update cannot wedge a privileged DaemonSet, and detection rules can be rolled
out and rolled back centrally.

**Correlation never treats silence as absence.** An asset no agent watches is
`unobserved`, never "unused"; a window in which the agent dropped events proves
nothing. Both rules are enforced in code and tested, because the failure mode —
quietly demoting real findings — is invisible when it happens.

**Suppression always cites a document.** Only vendor VEX statements suppress.
Everything else is demoted to a visible bucket with a reason attached.

## Language and formats

Go: static binary, mature OCI libraries, first-class eBPF support. SARIF for CI
consumers, CycloneDX/SPDX for SBOM, OpenVEX/CSAF for exceptions, and a local
cached vulnerability database so scans work offline and fast.

## Guest remediation assurance

The Go lab dispatcher validates the original inventory, campaign and
single-use authorization before handing a local selector to Ansible Runner.
The unprivileged offline guest worker boots disposable overlays. Its result
is an observation. A separate recorder binds that receipt to its execution
key. An independent test authority owns the expected results, scanner policy
and vendor decision. A distinct scanner producer signs each host snapshot.
An assessor signs the linked phase evidence offline after inspecting it.

The [qualification verifier](guest-qualification.md) checks this chain on
every read. It compares OS inventories against Syft, checks boot continuity,
configuration, controls, tests and scanner disagreements, and emits a
review report. Fleet rendering joins that report to exactly one current
tenant campaign. The PostgreSQL tenant role has no signing capability.
Neither dashboard mutates lifecycle decisions. Key custody, acquisition and
validation must be separated operationally.
