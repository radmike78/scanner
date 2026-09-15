# Open core

## The split, and why it is not 50/50

Trivy and Grype set the price of container scanning at zero, permanently. You
cannot charge for the scan. What people pay for in this category is the layer
that makes findings stop being their problem: history, ownership routing,
exception workflow with expiry, multi-cluster rollup, SLA reporting, audit
evidence. The incumbents monetize that layer, not the matcher.

**Apache-2.0, permanently — roughly 85%:** the CLI, all three scan engines, SBOM
output, VEX consumption, the correlation and prioritization engines, the eBPF
and ETW agents, the KubeVirt and Windows scanners, the assistant grounding
layer, SARIF/CycloneDX/SPDX export. This is the distribution, the credibility
with the practitioners whose complaints this is built around, and the only
realistic path to getting installed. A security tool nobody can audit is a hard
sell to exactly that audience.

**Commercial — roughly 15%:** the control plane. Finding history across time and
clusters, the drift dashboard, fleet-scale correlation, ownership mapping,
exception workflow, compliance report generation, RBAC/SSO, the hosted
assistant.

The technical boundary and the commercial boundary happen to coincide:
correlation at fleet scale needs a persistent server anyway. That is rare and
worth exploiting rather than fighting.

## Licensing constraints to respect

- Syft, Grype, Trivy and `cilium/ebpf` are Apache-2.0 or MIT — no issue.
- **libguestfs is the one to check.** The library is LGPL and the `virt-*` tools
  are GPL. Invoking the tools as separate processes is the conventional
  handling, but if a proprietary component ever links the library, get actual
  counsel before that decision is deep in the architecture. Keeping the VM
  scanner in the open-source half sidesteps the question entirely, which is
  another reason to do it.
- **No source-available license.** BSL/SSPL/Elastic-style terms are
  increasingly poison for security tooling specifically: enterprises run it on
  infrastructure they cannot easily explain to procurement, and the
  CNCF/Kubernetes community routes around it. Apache-2.0 core, proprietary
  server.

## Sequencing

Open source the scanner first and alone. Let it get adopted, watch which
operational complaints come back through issues, and build the commercial layer
against real demand rather than a guess. Nothing about that forecloses selling
later, and if the free tool gets no traction, that is cheap early information
the paid one would not have given.

## The honest counterweight

Open core in security is crowded and slow to monetize, and plenty of good tools
in this exact space became popular and never made a dollar.

Red Hat ACS (StackRox) already owns the OpenShift niche: bundled with OpenShift
Platform Plus, KubeVirt-aware, and free at the point of use for customers who
already bought the platform. Displacing "already included" is much harder than
displacing "expensive". The wedge is drift detection and runtime correlation,
which ACS does not do well — lead with that, not with breadth.

If the goal is revenue rather than adoption, the faster path is narrowing hard:
KubeVirt VM scanning, Windows guests included, is a genuinely underserved niche
where a focused commercial tool could charge from day one, precisely because
Trivy and Grype barely touch it.
