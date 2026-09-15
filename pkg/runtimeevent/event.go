// Package runtimeevent defines the agent-to-control-plane event schema.
//
// Two properties drive the shape of this schema:
//
//   - The agent emits observations, not verdicts. Detection logic lives in the
//     control plane, so a bad detection update can never wedge a privileged
//     DaemonSet. Staged rollout of rules is a control-plane concern; the agent
//     only ever ships events.
//   - The agent is assumed to be lossy under pressure. It has a fixed memory
//     and CPU ceiling, and when it hits the ceiling it drops events and says so
//     in Batch.Dropped rather than growing without bound. A correlation engine
//     that treats silence as "nothing happened" would turn agent backpressure
//     into false negatives, so DroppedCounts travels with the data.
package runtimeevent

import (
	"errors"
	"fmt"
	"time"
)

// SchemaVersion is the wire contract version. The control plane accepts the
// current and previous major-minor; agents upgrade independently of it.
const SchemaVersion = "1.0"

// Sensor is the kernel instrumentation the agent is built on. It is reported
// per batch because it bounds what the events can mean: an ETW sensor on a
// Windows node does not see the same things an eBPF sensor sees on Linux, and
// correlation must not treat the two as interchangeable coverage.
type Sensor string

const (
	// SensorEBPF is the Linux agent: CO-RE probes over syscalls, files and
	// sockets.
	SensorEBPF Sensor = "ebpf"
	// SensorETW is the Windows node agent: Event Tracing for Windows providers
	// (process, image load, network) for Windows containers. There is no eBPF
	// on Windows Server hosts, and the event vocabulary differs enough that the
	// control plane maps ETW events into this schema rather than the reverse.
	SensorETW Sensor = "etw"
	// SensorGuestAgent is an in-guest agent inside a KubeVirt VM. The
	// host-level sensor sees qemu's syscalls, never the guest's, so guest-level
	// runtime evidence requires this and nothing else will substitute.
	SensorGuestAgent Sensor = "guest_agent"
)

// Mode is the agent's operating mode.
type Mode string

const (
	// ModeLearn emits events and builds a baseline but routes no alerts. This
	// is the default for a newly installed agent: two weeks of baselining
	// before the first alert is what inverts the Falco alert-fatigue curve.
	ModeLearn Mode = "learn"
	// ModeEnforce evaluates detections against the established baseline.
	ModeEnforce Mode = "enforce"
)

// Batch is the unit of transport. Batches are idempotent: a control plane that
// sees the same BatchID twice discards the second copy, so the agent can retry
// freely after a network failure.
type Batch struct {
	SchemaVersion string    `json:"schema_version"`
	BatchID       string    `json:"batch_id"`
	Agent         AgentInfo `json:"agent"`
	SentAt        time.Time `json:"sent_at"`
	Events        []Event   `json:"events"`

	// Dropped counts events the agent discarded since the previous batch,
	// keyed by EventKind. Non-empty Dropped means this window's evidence is
	// incomplete and must not be read as absence.
	Dropped map[EventKind]uint64 `json:"dropped,omitempty"`
	// WindowStart and WindowEnd bound the observation period this batch covers,
	// including the dropped events.
	WindowStart time.Time `json:"window_start"`
	WindowEnd   time.Time `json:"window_end"`
}

// AgentInfo travels with every batch: the fleet's kernel and BTF skew is the
// single largest source of eBPF support load, so it is reported continuously
// rather than discovered during an incident.
type AgentInfo struct {
	ID      string `json:"id"`
	Node    string `json:"node"`
	Cluster string `json:"cluster,omitempty"`
	Version string `json:"version"`
	Mode    Mode   `json:"mode"`

	// OS is linux or windows.
	OS     string `json:"os,omitempty"`
	Sensor Sensor `json:"sensor,omitempty"`

	// KernelRelease is the Linux kernel release, or the Windows build string
	// (10.0.20348.2340) for an ETW sensor.
	KernelRelease string `json:"kernel_release"`
	// BTF is whether the kernel exposes BTF, i.e. whether CO-RE probes loaded
	// or the agent fell back to a reduced probe set. Meaningless for ETW.
	BTF bool `json:"btf"`
	// ProbeSet names which probes actually attached on this kernel.
	ProbeSet []string `json:"probe_set,omitempty"`
	// Degraded is set when the agent is running below full capability:
	// probes that failed to attach, ceilings being hit, ring buffer overruns.
	Degraded       bool     `json:"degraded,omitempty"`
	DegradedReason []string `json:"degraded_reason,omitempty"`

	// Budget is the agent's self-imposed ceiling and its current usage. An
	// agent that exceeds its ceiling sheds load and reports it; it never
	// competes with the workloads it is watching.
	Budget ResourceBudget `json:"budget"`
}

// ResourceBudget is the agent's resource ceiling and current consumption.
type ResourceBudget struct {
	CPUMilliLimit     int     `json:"cpu_milli_limit"`
	CPUMilliUsed      int     `json:"cpu_milli_used"`
	MemoryMBLimit     int     `json:"memory_mb_limit"`
	MemoryMBUsed      int     `json:"memory_mb_used"`
	EventsPerSecLimit int     `json:"events_per_sec_limit"`
	ShedRatio         float64 `json:"shed_ratio,omitempty"` // 0..1 of events sampled away
}

// EventKind is the observation type. Kept small on purpose: each kind costs a
// probe, and probes cost CPU on every syscall they attach to.
type EventKind string

const (
	KindProcessExec    EventKind = "process_exec"
	KindProcessExit    EventKind = "process_exit"
	KindFileOpen       EventKind = "file_open"
	KindLibraryLoad    EventKind = "library_load"
	KindSocketListen   EventKind = "socket_listen"
	KindSocketConnect  EventKind = "socket_connect"
	KindSocketAccept   EventKind = "socket_accept"
	KindPrivEscalate   EventKind = "priv_escalate" // setuid, capset, new namespace
	KindContainerStart EventKind = "container_start"
	KindContainerStop  EventKind = "container_stop"
	// KindVMDeviceAttach is hypervisor-level: the agent sees qemu's syscalls,
	// not the guest's. Guest-level runtime detection needs an in-guest agent.
	KindVMDeviceAttach EventKind = "vm_device_attach"
)

// Event is one observation.
type Event struct {
	ID   string    `json:"id"` // ULID; idempotency key within a batch
	Kind EventKind `json:"kind"`
	// WallTime is the host clock; MonotonicNS is the kernel's monotonic clock,
	// which is what ordering is computed from. Wall clocks on nodes disagree.
	WallTime    time.Time `json:"wall_time"`
	MonotonicNS uint64    `json:"monotonic_ns"`

	Subject Subject `json:"subject"`
	Process Process `json:"process"`

	File   *FileEvent   `json:"file,omitempty"`
	Socket *SocketEvent `json:"socket,omitempty"`
	Priv   *PrivEvent   `json:"priv,omitempty"`
}

// Subject ties an event to an asset in the unified model. Resolution happens on
// the agent, which has the cgroup and the CRI metadata; the control plane must
// not have to re-derive it.
type Subject struct {
	// AssetID is the unified-model ID, e.g. running_container:<container uid>.
	AssetID     string `json:"asset_id"`
	ContainerID string `json:"container_id,omitempty"`
	PodUID      string `json:"pod_uid,omitempty"`
	Namespace   string `json:"namespace,omitempty"`
	// VMIName is set when the subject is a KubeVirt virt-launcher process.
	VMIName string `json:"vmi_name,omitempty"`
	// ImageDigest lets the control plane join runtime evidence to an image SBOM
	// even before the pod's owner chain is resolved.
	ImageDigest string `json:"image_digest,omitempty"`
}

// Process is the acting process. Exe and its digest are what evidence is
// matched back to packages with; comm alone is not enough.
type Process struct {
	PID  int32  `json:"pid"`
	PPID int32  `json:"ppid"`
	Comm string `json:"comm"`
	Exe  string `json:"exe,omitempty"`
	// ExeDigest is a sha256 of the executable, computed lazily and cached by
	// inode. Absent when hashing was shed for budget.
	ExeDigest string   `json:"exe_digest,omitempty"`
	Args      []string `json:"args,omitempty"`
	UID       uint32   `json:"uid"`
	GID       uint32   `json:"gid"`
	// StartMonotonicNS disambiguates recycled PIDs.
	StartMonotonicNS uint64 `json:"start_monotonic_ns,omitempty"`
	CgroupPath       string `json:"cgroup_path,omitempty"`
	// Interactive marks a process attached to a TTY: shell-in-container
	// detection depends on it, and it is cheaper to record here than to infer.
	Interactive bool `json:"interactive,omitempty"`
}

// FileEvent is a file access.
type FileEvent struct {
	Path  string `json:"path"`
	Flags string `json:"flags,omitempty"` // read, write, exec
	// InContainerPath is the path as the container sees it, when the agent
	// resolved the overlay mapping.
	InContainerPath string `json:"in_container_path,omitempty"`
}

// SocketEvent is a network operation.
type SocketEvent struct {
	Protocol  string `json:"protocol"` // tcp, udp
	LocalIP   string `json:"local_ip,omitempty"`
	LocalPort int    `json:"local_port,omitempty"`
	PeerIP    string `json:"peer_ip,omitempty"`
	PeerPort  int    `json:"peer_port,omitempty"`
	// PeerScope is resolved by the agent from the node's cluster CIDRs:
	// pod, service, node, external.
	PeerScope string `json:"peer_scope,omitempty"`
}

// PrivEvent is a privilege transition.
type PrivEvent struct {
	Op           string   `json:"op"` // setuid, capset, unshare
	FromUID      uint32   `json:"from_uid,omitempty"`
	ToUID        uint32   `json:"to_uid,omitempty"`
	AddedCaps    []string `json:"added_caps,omitempty"`
	NewNamespace string   `json:"new_namespace,omitempty"`
}

// Validate rejects batches that cannot be safely correlated. It is intentionally
// strict about identity fields and lenient about everything else: an event with
// no subject is unattributable, but an event with no exe path is still useful.
func (b *Batch) Validate() error {
	if b.SchemaVersion == "" {
		return errors.New("schema_version is required")
	}
	if b.BatchID == "" {
		return errors.New("batch_id is required")
	}
	if b.Agent.ID == "" || b.Agent.Node == "" {
		return errors.New("agent id and node are required")
	}
	if b.Agent.Mode != ModeLearn && b.Agent.Mode != ModeEnforce {
		return fmt.Errorf("unknown agent mode %q", b.Agent.Mode)
	}
	switch b.Agent.Sensor {
	case "", SensorEBPF, SensorETW, SensorGuestAgent:
	default:
		return fmt.Errorf("unknown sensor %q", b.Agent.Sensor)
	}
	if !b.WindowEnd.IsZero() && !b.WindowStart.IsZero() && b.WindowEnd.Before(b.WindowStart) {
		return errors.New("window_end precedes window_start")
	}
	seen := make(map[string]struct{}, len(b.Events))
	for i, e := range b.Events {
		if e.ID == "" {
			return fmt.Errorf("event %d: id is required", i)
		}
		if _, dup := seen[e.ID]; dup {
			return fmt.Errorf("event %d: duplicate id %q", i, e.ID)
		}
		seen[e.ID] = struct{}{}
		if e.Kind == "" {
			return fmt.Errorf("event %d: kind is required", i)
		}
		if e.Subject.AssetID == "" {
			return fmt.Errorf("event %d: subject.asset_id is required", i)
		}
	}
	return nil
}

// Lossy reports whether the batch covers a window in which the agent dropped
// events. Correlation must not infer "package unused" from a lossy window.
func (b *Batch) Lossy() bool {
	if b.Agent.Degraded {
		return true
	}
	for _, n := range b.Dropped {
		if n > 0 {
			return true
		}
	}
	return false
}
