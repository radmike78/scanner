# Agent → control plane event schema

Source: [`pkg/runtimeevent`](../pkg/runtimeevent/event.go). Wire version `1.0`;
the control plane accepts the current and previous major-minor so agents upgrade
independently.

## Two properties drive the shape

**The agent emits observations, not verdicts.** No rule evaluation happens in
the privileged DaemonSet. A bad detection update can therefore never take down a
node's agent, and rules roll out and roll back centrally without touching the
fleet. This is not a theoretical concern: agents in this category have shipped
updates that consumed an entire CPU core across whole estates.

**The agent is assumed to be lossy.** It has fixed CPU and memory ceilings, and
when it hits them it sheds load and *says so* — `Batch.Dropped` per event kind,
plus `AgentInfo.Degraded`. Correlation reads `Batch.Lossy()` and refuses to
conclude "package unused" from a window where events were dropped. An agent that
silently grew instead would eventually be the outage; an agent that silently
dropped would turn backpressure into false negatives.

## Batch

```jsonc
{
  "schema_version": "1.0",
  "batch_id": "01J9QK7ZB4Q0",          // idempotency key; retry freely
  "agent": { ... },
  "window_start": "...", "window_end": "...",  // what this batch covers
  "dropped": { "file_open": 5000 },    // non-empty ⇒ evidence is incomplete
  "events": [ ... ]
}
```

`AgentInfo` reports continuously, not on demand: node, cluster, mode, OS,
sensor, kernel release, BTF availability, which probes actually attached, and
the resource budget with current usage. Kernel and BTF skew is the largest
source of eBPF support load in any fleet, so it is visible before an incident
rather than discovered during one.

## Sensors

| Sensor | Where | Sees |
| --- | --- | --- |
| `ebpf` | Linux nodes | syscalls, file access, sockets, privilege transitions |
| `etw` | Windows nodes | ETW process/image-load/network providers for Windows containers |
| `guest_agent` | inside a VM guest | guest-level activity; the only way to get it |

The host sensor sees `qemu`'s syscalls, never the guest's. A VM's runtime
evidence from a host sensor is hypervisor-level behaviour only.

## Modes

`learn` is the default for a newly installed agent: collect, baseline, route no
alerts. `enforce` evaluates against the established baseline. Coverage records
which mode produced it, and reports say so, so nobody mistakes a baselining
window for a quiet one.

## Events

`process_exec`, `process_exit`, `file_open`, `library_load`, `socket_listen`,
`socket_connect`, `socket_accept`, `priv_escalate`, `container_start`,
`container_stop`, `vm_device_attach`. The set is deliberately small: each kind
costs a probe, and probes cost CPU on every syscall they attach to.

Each event carries:

- **`subject`** — the unified-model asset ID, resolved on the agent, which has
  the cgroup and CRI metadata. The control plane should never have to re-derive
  it. `image_digest` is included so evidence can join an image SBOM before the
  pod's owner chain is resolved.
- **`process`** — PID/PPID, comm, exe path and lazily-computed exe digest,
  args, UID/GID, cgroup, start time (to disambiguate recycled PIDs), and
  `interactive` for TTY attachment, since shell-in-container detection needs it
  and inferring it later is more expensive than recording it.
- **Kind-specific payload** — file, socket or privilege detail.
- **Both clocks.** `monotonic_ns` orders events; `wall_time` is for humans. Node
  wall clocks disagree, and ordering built on them produces nonsense.

## Validation

`Batch.Validate()` is strict about identity (schema version, batch ID, agent ID
and node, known mode and sensor, unique event IDs, a subject on every event) and
lenient about everything else. An event without a subject is unattributable; an
event without an exe path is still useful.
