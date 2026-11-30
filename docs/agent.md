# The runtime agent

## Why runtime is in v1 rather than deferred

Correlation is the product, and correlation needs runtime data. Shipping static
scanning first and adding an agent later means shipping a year of a tool that is
indistinguishable from Trivy.

## The failure curve to avoid

The documented lifecycle of runtime security tooling: installation takes ten
minutes; by week two the alert channel has four thousand messages; someone mutes
it; by month three nobody remembers it is running. Default rulesets produce
hundreds of false positives per day from CI pipelines, package installs and
debug tooling, and writing a rule that distinguishes an attacker's shell from an
ordinary one is a two-week calibration exercise per environment.

Three deliberate inversions:

**1. Learn mode by default.** A new agent collects and baselines for two weeks
before a single alert routes anywhere. The baseline is per workload, not global.
Reports state plainly when coverage came from a learning agent.

**2. Detection lives in the control plane.** The agent ships observations. Rules
are versioned, staged, and reversible centrally, and a bad rule cannot pin a
node's CPU.

**3. The agent's own safety is a marketed property, not a footnote.** After
well-publicised agent-caused outages, "our agent cannot take your fleet down" is
a sales argument:

- Hard CPU and memory ceilings enforced inside the agent, reported in every
  batch (`ResourceBudget`).
- Graceful degradation: shed sampling first, then drop with counters, never grow
  unbounded. Dropping is reported so correlation can distrust that window.
- Staged rollout of agent and rule updates, with automatic rollback on a
  degraded-agent signal.
- Probes that fail to attach degrade the sensor rather than failing the pod.

## Linux: eBPF

`cilium/ebpf` for the loader and verifier plumbing; the probes are ours. Budget
time for the parts that always cost more than expected: kernel version skew,
CO-RE/BTF availability on older hosts, and the fact that you cannot meaningfully
test any of it without a VM matrix. `AgentInfo` reports BTF availability and the
probe set that actually attached, so a fleet's skew is visible continuously.

On OpenShift, the DaemonSet needs a custom SecurityContextConstraint. It is in
`deploy/grants/openshift-scc`, scoped to the agent's ServiceAccount and narrower
than the built-in `privileged` SCC, and **an administrator applies it** — Krino
holds no permission to create or bind SCCs, so it cannot grant itself one.
Telling a platform team to run `oc adm policy add-scc-to-user privileged` is how
a tool fails review; quietly granting itself the equivalent is worse.

## Windows: ETW

There is no eBPF on Windows Server hosts. The Windows node agent uses Event
Tracing for Windows providers (process creation, image load, network) and the
control plane maps those into the same event schema. Coverage from an ETW sensor
is recorded as such; it is not interchangeable with eBPF coverage, and the
mapping is lossy in both directions.

## VMs

A host-level sensor sees `virt-launcher`/`qemu` syscalls, not guest activity. So:

- **v1:** hypervisor-level behaviour — unexpected device attach, egress from the
  VM's network path, virt-launcher anomalies.
- **Guest-level:** requires an in-guest agent, full stop. That is a later
  decision, and a much bigger support commitment on Windows guests.

## Rootless Podman

User namespaces and fuse-overlayfs mean UID mapping and path resolution need
explicit handling rather than assuming the node's view matches the container's.
