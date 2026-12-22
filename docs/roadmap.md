# Krino product roadmap

Use the [feature completion matrix](feature-completion.md) to choose engineering work and the [release register](release-readiness.md#kubernetes-product-sequence) to check evidence and remaining gates. The [architecture](architecture.md#kubernetes-product-boundary) and [defensive research register](defensive-research.md) describe the technical direction.

Krino helps application teams decide which findings affect their workloads, what exposure could mean, how to reduce risk and how to verify a repair independently. Keep deterministic evidence and controls usable with AI disabled. Support Kubernetes through Helm and OCI standards, and standalone Podman evaluation. Preserve existing guest remediation and platform tests. Further standalone host expansion is deferred.

## Evaluation engineering

Develop these workstreams in parallel where interfaces allow. Select changes small enough for review and regression testing. Keep local evaluation accessible throughout. Protect the production boundary even in disposable environments.

| Workstream | Development outcome |
|---|---|
| Application and container repair | Coordinate Java, Node.js, Python and Linux changes. Check native dependency solutions, compatibility, application tests and recovery against immutable inputs. |
| Kubernetes | Join authorized cluster and workload inventory to running image identities. Provide reversible manifest and policy proposals with controlled staging. |
| Registries | Bring provider discovery, scoped acquisition and scheduling together under the existing tenant and worker controls. |
| Intelligence and practices | Keep signed sources current, explain applicability and urgency, and separate evidence for vulnerabilities, configuration risks and compliance. |
| AI workload security | Assess model provenance, inference configuration, permissions and resources. Distinguish declared configuration from observed behavior. |
| Administration | Integrate identity, roles, fleet ownership, campaigns, deadlines, exceptions, notice delivery and audit. |
| Disconnected use | Exercise installation, database and evidence transfer, repair inputs and recovery without egress. |
| Product experience | Make supported operations discoverable from the console, with role-aware reporting, accessible navigation and an installable evaluation package. |

A feature exits development only with the required backend, interface, authorization, user workflow, error handling, regression results and documentation. Track external evidence in the [separate qualification backlog](feature-completion.md#separate-qualification-backlog). A missing independent Python assessment does not hold up unrelated features. Claims of security closure, enterprise support and release authority still require their original approvals.

## Historical planning notes

The original estimates, scope and ordering below are retained for traceability. They no longer set priorities or establish acceptance.

## Done — the correlation spine

Implemented in this repository, with tests and runnable example bundles:

- Unified asset model, including Windows servicing coordinates and drift origin
  ([`pkg/asset`](../pkg/asset))
- Agent → control plane event schema with backpressure and idempotency
  ([`pkg/runtimeevent`](../pkg/runtimeevent))
- Correlation engine: evidence attribution, ancestor propagation, coverage
  honesty ([`pkg/correlate`](../pkg/correlate))
- Prioritization engine with auditable scoring and VEX-backed suppression
  ([`pkg/prioritize`](../pkg/prioritize))
- Multi-engine consensus and disagreement adjudication
  ([`pkg/consensus`](../pkg/consensus))
- Assistant grounding, guardrails and read-only tool surface
  ([`pkg/assistant`](../pkg/assistant))
- Feed registry, per-source freshness model and update scheduling
  ([`pkg/feed`](../pkg/feed))
- Remediation planning: compatibility verdicts with evidence, consequences,
  alternatives and verification steps ([`pkg/remediate`](../pkg/remediate))
- Estate-shaped reporting, so output never mentions what the customer does not
  run ([`pkg/report`](../pkg/report))
- Fix verification: generate the Containerfile, build the candidate with Podman,
  run it unprivileged, diagnose what broke ([`pkg/verify`](../pkg/verify))
- SARIF, JSON and terminal reporting ([`pkg/report`](../pkg/report))
- `krino` over a scan bundle ([`cmd/krino`](../cmd/krino))

- Operator API: six kinds with generated CRDs, manifests, RBAC and the
  decisions that govern them ([`pkg/apis`](../pkg/apis), [`deploy/`](../deploy),
  [`pkg/operator`](../pkg/operator))

- Ownership routing and SLAs, grouped by fix with keys stable across rescans
  ([`pkg/owner`](../pkg/owner))
- VEX emission grounded in observed runtime evidence
  ([`pkg/vex`](../pkg/vex))

- Collector: OCI pull, layer flattening with whiteouts, dpkg/apk/npm/Python
  inventory ([`pkg/collect`](../pkg/collect))
- Matcher: OSV archives with Debian and Alpine version ordering, CVSS v3.1
  scoring, distro urgency ([`pkg/match`](../pkg/match))
- Exploitation data: CISA KEV and EPSS, from a URL or a file
  ([`pkg/threat`](../pkg/threat))
- Registry credentials: explicit flags, Kubernetes pull secrets, Podman and
  Docker auth files, credential helpers, internal CAs
  ([`pkg/registry`](../pkg/registry))

- Absorption rate: are we keeping pace, per team, with a date attached
  ([`pkg/absorb`](../pkg/absorb))
- Rebuild impact: what a rebase clears and introduces, measured from two real
  inventories ([`pkg/rebase`](../pkg/rebase))
- The automated rebuild loop: quantify, prove, propose, with gates that fail
  closed and a pinned rollback ([`pkg/autofix`](../pkg/autofix))
- Opening the pull request: conditional commits, idempotent runs, and no ability
  to merge or approve ([`pkg/github`](../pkg/github))

- The plan of attack: findings grouped into actions, ordered by CISA's SSVC
  decision and exploitability here, with deadlines, owners and VEX output
  ([`pkg/plan`](../pkg/plan), [`pkg/ssvc`](../pkg/ssvc), [`pkg/brief`](../pkg/brief);
  see [plan-of-attack.md](plan-of-attack.md))
- CVE records with CISA's vulnrichment assessments, CWE and CVSS v4
  ([`pkg/cverecord`](../pkg/cverecord))
- Go program inventory and static code presence, including inlined functions
  ([`pkg/collect`](../pkg/collect), [`pkg/reach`](../pkg/reach))
- Cluster context from exported objects: exposure, hardening, Secrets and
  service-account blast radius ([`pkg/kube`](../pkg/kube))
- Trivy, Grype and SARIF reports reconciled through the consensus layer
  ([`pkg/ingest`](../pkg/ingest))
- Signatures, provenance attestations and SBOM discovery; OS and toolchain
  support status ([`pkg/provenance`](../pkg/provenance), [`pkg/lifecycle`](../pkg/lifecycle))

## Next — the rest of collection and matching

Wrapped as libraries, not rebuilt:

1. ~~rpm inventory~~ — done: SQLite, Berkeley DB and NDB databases read
   without rpm, matched against Red Hat, Rocky, AlmaLinux and SUSE
   advisories (see [scanning.md](scanning.md#rpm-images)). Amazon Linux,
   Oracle Linux and Fedora are done too, and so is Red Hat VEX for unfixed
   flaws
2. Java archive coordinates are done (see [java-and-ai.md](java-and-ai.md));
   the Java runtime itself, when it is not an operating system package, is
   not matched yet
3. Local store backends: `containers/storage` (Podman, CRI-O) and containerd's
   content store. No Docker socket: Podman is the only engine this tool drives
4. `syft` for SBOM; Clair (`claircore`) as a further matching engine. Trivy and
   Grype reports can already be reconciled with `krino plan --import`
4. The updater daemon behind `pkg/feed`: incremental fetch, signed bundles,
   atomic swap and rollback, air-gapped export/import
5. ~~Red Hat VEX~~ (done: unfixed, deferred and won't-fix states) and MSRC ingestion — the two feeds that do the most work
6. containerDisk path (free: it is an OCI image)

## Then — agent, learn mode first (~8 weeks)

6. eBPF agent emitting the event schema, learn mode default, ceilings enforced
7. The operator's controller loops: managers, informers, owned Jobs and
   DaemonSets. Every judgement they need is already written and tested in
   `pkg/operator`
8. ETW agent for Windows nodes
9. VM snapshot path: CSI VolumeSnapshot → scanner Job → libguestfs; NTFS and
   registry-hive reader for Windows guests

## Then — remediation evidence (~4 weeks)

Feeds the planner that already exists:

- soname extraction and symbol diffing between installed and candidate versions
- changelog, errata and MSRC known-issue ingestion
- re-scanning the built candidate to report what the upgrade introduced
  (the build, run and baseline comparison already exist in `pkg/verify`)

## Then — the layer that makes it worth building (~4 weeks)

10. Fleet-scale correlation and drift dashboards
11. Exception workflow with expiry, wired to VEX documents
12. Consensus benchmark published continuously as a public artifact

## Added after surveying the market

See [gaps.md](gaps.md) for the evidence behind each:

- ~~Admission webhook: refuse images whose latest scan carries act-now findings,
  with unscanned treated as unknown rather than clean~~ — done: `krino admit`
  and `krino scan --registry`, see [admission.md](admission.md)
- Re-evaluate stored SBOMs when a feed changes, instead of rescanning on a cron
- Static reachability for languages beyond Go (Java, Python, JavaScript call
  graphs), and runtime confirmation from the agent
- Admission policy from the plan: refuse images with Act decisions, unverified
  signatures or unsupported platforms
- Inventory AI model artifacts and their format risk
- Malware detection, and secret scanning with entropy and validators
- Supply-chain hardening of this project itself: pin actions by digest, verify
  engine binaries, sign releases
- A size budget on `Scan` status so results never accumulate in etcd

## Deliberately out of scope for v1

- Guest-level VM runtime detection (needs an in-guest agent)
- Cloud posture management — a different product
- Agentless cloud-account scanning

## Known unknowns worth tracking

- libguestfs in a pod without `/dev/kvm` is slow enough to change the design;
  LVM, LUKS, btrfs and BitLocker guests each need explicit handling
- Kernel/BTF skew across a real fleet is the main eBPF cost driver
- Rootless Podman UID mapping and fuse-overlayfs path resolution
- Windows base image servicing cadence vs. scan freshness expectations
