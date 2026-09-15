// Package asset defines the unified asset model.
//
// Every scannable thing — a container image in a registry, a container running
// on a node, a KubeVirt containerDisk, a PVC snapshot of a VM disk, a live VM,
// or the node itself — resolves to the same Asset shape. Container-shaped
// schemas with VM support bolted on are the thing this model exists to avoid:
// an inventory consumer should not need to know how the rootfs was obtained.
package asset

import (
	"fmt"
	"sort"
	"strings"
	"time"
)

// Kind is what an asset physically is. It says nothing about how it was
// collected; that lives in Source.
type Kind string

const (
	// KindContainerImage is an OCI image, addressed by digest.
	KindContainerImage Kind = "container_image"
	// KindRunningContainer is a live container, scanned through /proc/<pid>/root.
	KindRunningContainer Kind = "running_container"
	// KindVMDisk is a guest disk image: a KubeVirt containerDisk layer or a
	// PVC/VolumeSnapshot mounted read-only.
	KindVMDisk Kind = "vm_disk"
	// KindRunningVM is a live VirtualMachineInstance. Inventory for it
	// always comes from a related KindVMDisk asset; runtime evidence for it is
	// hypervisor-level only.
	KindRunningVM Kind = "running_vm"
	// KindNode is a cluster node's host filesystem.
	KindNode Kind = "node"
)

// Collector is how inventory for an asset was obtained. This matters for
// interpreting completeness: a registry pull sees the image only, a live rootfs
// walk sees drift, a guest mount may be partial if a filesystem was unreadable.
type Collector string

const (
	CollectorRegistry       Collector = "registry"    // OCI distribution pull
	CollectorLocalStore     Collector = "local_store" // containers/storage or containerd content store
	CollectorProcRoot       Collector = "proc_root"   // /proc/<pid>/root on a node
	CollectorGuestMount     Collector = "guest_mount" // libguestfs over a disk image
	CollectorNodeFilesystem Collector = "node_filesystem"
)

// Runtime is the container or VM runtime that owns a live asset.
type Runtime string

const (
	RuntimeDocker     Runtime = "docker"
	RuntimeContainerd Runtime = "containerd"
	RuntimeCRIO       Runtime = "crio"
	RuntimePodman     Runtime = "podman"
	RuntimeKubeVirt   Runtime = "kubevirt"
)

// Asset is one scannable unit.
type Asset struct {
	// ID is stable across scans of the same thing. Use NewID so that the same
	// image digest or the same pod/container UID always collapses to one node
	// in the graph.
	ID   string `json:"id"`
	Kind Kind   `json:"kind"`
	// Name is for humans: an image reference, a pod/container name, a VM name.
	Name string `json:"name"`

	Source   Source    `json:"source"`
	Platform Platform  `json:"platform"`
	Workload *Workload `json:"workload,omitempty"`

	// Parents links an asset to what it was derived from: a running container
	// to its image, a running VM to the disk that was snapshotted. Findings on a
	// parent are inherited by children unless runtime evidence contradicts them.
	Parents []string `json:"parents,omitempty"`

	Packages []Package `json:"packages,omitempty"`

	// User is the UID or username the image runs as. It matters for fix
	// testing: a candidate exercised as root hides exactly the permission
	// failures that show up in production.
	User string `json:"user,omitempty"`

	// Partial is set when inventory is known to be incomplete (an unreadable
	// LUKS volume, a scan that hit its deadline). Suppression decisions must
	// never be made from partial inventory.
	Partial bool     `json:"partial,omitempty"`
	Gaps    []string `json:"gaps,omitempty"`

	CollectedAt time.Time         `json:"collected_at"`
	Labels      map[string]string `json:"labels,omitempty"`
}

// Source records how the asset was reached.
type Source struct {
	Collector Collector `json:"collector"`
	Runtime   Runtime   `json:"runtime,omitempty"`
	// Reference is the locator this collector used: an image reference, a
	// container ID, a VolumeSnapshot name, a node name.
	Reference string `json:"reference,omitempty"`
	// Digest is the content digest where one exists (image manifest digest,
	// snapshot content digest). Empty for live rootfs walks, which have no
	// stable content address.
	Digest string `json:"digest,omitempty"`
}

// Platform is the OS the inventory came from.
type Platform struct {
	OS            string `json:"os"`                       // linux, windows
	Architecture  string `json:"architecture,omitempty"`   // amd64, arm64
	Distro        string `json:"distro,omitempty"`         // rhel, alpine, debian, ubuntu, wolfi
	DistroVersion string `json:"distro_version,omitempty"` // 9.4, 3.20
	// KernelRelease is set for running containers (the node kernel they share)
	// and for VM disks where a kernel was identified.
	KernelRelease string `json:"kernel_release,omitempty"`

	// Build and UBR are the Windows servicing coordinates: build number
	// (e.g. 20348 for Server 2022) and Update Build Revision, the ".2340" in
	// 10.0.20348.2340. Windows vulnerability matching is servicing-state
	// matching, not package matching — a cumulative update moves the UBR and
	// supersedes a long tail of KBs without changing any "package version" a
	// Linux-shaped extractor would recognise.
	Build string `json:"build,omitempty"`
	UBR   int    `json:"ubr,omitempty"`
	// Edition is the Windows SKU (ServerDatacenter, ServerStandard,
	// ServerDatacenterNano) — MSRC advisories are scoped by it.
	Edition string `json:"edition,omitempty"`
	// ServicingChannel distinguishes LTSC from Annual Channel images, which
	// have different support lifetimes and different update cadences.
	ServicingChannel string `json:"servicing_channel,omitempty"`
}

// IsWindows reports whether this asset needs the Windows extractor and the
// MSRC feed rather than a package database and distro advisories.
func (p Platform) IsWindows() bool { return p.OS == "windows" }

// Workload is the Kubernetes/OpenShift placement of a live asset. It drives
// exposure scoring, so it is deliberately part of the core model rather than an
// annotation bag.
type Workload struct {
	Cluster        string `json:"cluster,omitempty"`
	Namespace      string `json:"namespace,omitempty"`
	Kind           string `json:"kind,omitempty"` // Pod, VirtualMachineInstance
	Name           string `json:"name,omitempty"`
	UID            string `json:"uid,omitempty"`
	Node           string `json:"node,omitempty"`
	ServiceAccount string `json:"service_account,omitempty"`

	// Exposure is how reachable this workload is. Resolved from Service and
	// Ingress/Route objects by the control plane, not guessed by the agent.
	Exposure Exposure `json:"exposure,omitempty"`

	// Privileged, HostPID, HostNetwork raise the blast radius of any finding
	// that turns out to be reachable.
	Privileged  bool `json:"privileged,omitempty"`
	HostPID     bool `json:"host_pid,omitempty"`
	HostNetwork bool `json:"host_network,omitempty"`
}

// Exposure is network reachability, coarsest useful granularity.
type Exposure string

const (
	ExposureUnknown  Exposure = ""
	ExposureNone     Exposure = "none"     // no listening port reachable off the pod
	ExposureLocal    Exposure = "local"    // node-local only
	ExposureCluster  Exposure = "cluster"  // ClusterIP reachable
	ExposureInternet Exposure = "internet" // Ingress/Route/LoadBalancer
)

// Origin says where a package was found relative to the image it came from.
// OriginDrift is the finding class image scanning structurally cannot produce.
type Origin string

const (
	// OriginImage means the package is present in the immutable image layers.
	OriginImage Origin = "image"
	// OriginDrift means the package exists in the live rootfs but not in the
	// image: installed by an entrypoint, mounted in, or written at runtime.
	OriginDrift Origin = "drift"
	// OriginGuest means the package came from a VM guest filesystem.
	OriginGuest Origin = "guest"
)

// Package is one installed component.
type Package struct {
	ID      string `json:"id"` // unique within the asset
	Name    string `json:"name"`
	Version string `json:"version"`
	Type    string `json:"type"` // apk, deb, rpm, npm, golang, python, maven, ...
	PURL    string `json:"purl,omitempty"`

	// SourceName and SourceVersion carry the distro source package. Matching
	// against distro advisories requires these; matching binary names against
	// NVD CPEs is how backport blindness happens.
	SourceName    string `json:"source_name,omitempty"`
	SourceVersion string `json:"source_version,omitempty"`

	Origin Origin `json:"origin,omitempty"`
	// Locations are paths within the asset's filesystem. Runtime evidence is
	// matched back to packages through these.
	Locations []string `json:"locations,omitempty"`
	// LayerDigest is the OCI layer a package was introduced by, when known.
	LayerDigest string `json:"layer_digest,omitempty"`

	Licenses []string `json:"licenses,omitempty"`
	// EOL marks a component whose upstream support has ended. Unsupported
	// versions are a finding in their own right, not only a CVE multiplier.
	EOL bool `json:"eol,omitempty"`

	// KB is the Microsoft knowledge base article for a Windows update package
	// (type "windows-update"), e.g. KB5034129.
	KB string `json:"kb,omitempty"`
	// Superseded marks an update that a later cumulative update replaced. A
	// superseded KB being absent is not a missing patch, and treating it as one
	// is the Windows equivalent of backport blindness.
	Superseded bool `json:"superseded,omitempty"`
}

// Windows package types. Windows inventory comes from three places that need
// separate extractors, so they stay separate in the model.
const (
	// TypeWindowsUpdate is a servicing package from the CBS registry hive.
	TypeWindowsUpdate = "windows-update"
	// TypeMSI is a product from the Windows Installer database / uninstall keys.
	TypeMSI = "msi"
	// TypeWindowsComponent is a WinSxS component, which is what file-version
	// level matching resolves against.
	TypeWindowsComponent = "windows-component"
)

// NewID builds a stable asset ID. Content-addressable assets key on their
// digest; live assets key on the identity the runtime gives them, so repeated
// scans of one running container collapse to a single asset.
func NewID(kind Kind, key string) string {
	key = strings.TrimSpace(key)
	if key == "" {
		key = "unknown"
	}
	return fmt.Sprintf("%s:%s", kind, key)
}

// FindPackage returns the package with the given ID.
func (a *Asset) FindPackage(id string) (Package, bool) {
	for _, p := range a.Packages {
		if p.ID == id {
			return p, true
		}
	}
	return Package{}, false
}

// PackagesByPath indexes packages by every location they claim. A path may be
// claimed by more than one package (shared files, overlapping manifests), so
// values are slices.
func (a *Asset) PackagesByPath() map[string][]Package {
	idx := make(map[string][]Package)
	for _, p := range a.Packages {
		for _, loc := range p.Locations {
			idx[loc] = append(idx[loc], p)
		}
	}
	return idx
}

// Drift returns the packages present in the live rootfs but absent from the
// image the asset was built from.
func (a *Asset) Drift() []Package {
	var out []Package
	for _, p := range a.Packages {
		if p.Origin == OriginDrift {
			out = append(out, p)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// Graph is a set of assets and the edges between them, as returned by one scan.
type Graph struct {
	Assets []Asset `json:"assets"`
}

// ByID indexes the graph.
func (g *Graph) ByID() map[string]*Asset {
	idx := make(map[string]*Asset, len(g.Assets))
	for i := range g.Assets {
		idx[g.Assets[i].ID] = &g.Assets[i]
	}
	return idx
}

// Descendants walks the reverse of Parents transitively: given an image, the
// running containers and VMs derived from it. Exposure and runtime coverage
// flow along this edge — an image is as exposed as the most exposed workload
// running it.
func (g *Graph) Descendants(id string) []*Asset {
	children := map[string][]*Asset{}
	for i := range g.Assets {
		for _, p := range g.Assets[i].Parents {
			children[p] = append(children[p], &g.Assets[i])
		}
	}
	seen := map[string]bool{id: true}
	var out []*Asset
	queue := []string{id}
	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		for _, c := range children[cur] {
			if seen[c.ID] {
				continue
			}
			seen[c.ID] = true
			out = append(out, c)
			queue = append(queue, c.ID)
		}
	}
	return out
}

// EffectiveExposure is the exposure of an asset including everything derived
// from it. A finding on an image sitting in a registry is scored against how
// that image is actually deployed, which is the question a platform team is
// really asking.
func (g *Graph) EffectiveExposure(id string) Exposure {
	best := ExposureUnknown
	if a, ok := g.ByID()[id]; ok && a.Workload != nil {
		best = a.Workload.Exposure
	}
	for _, d := range g.Descendants(id) {
		if d.Workload == nil {
			continue
		}
		if exposureRank(d.Workload.Exposure) > exposureRank(best) {
			best = d.Workload.Exposure
		}
	}
	return best
}

func exposureRank(e Exposure) int {
	switch e {
	case ExposureInternet:
		return 4
	case ExposureCluster:
		return 3
	case ExposureLocal:
		return 2
	case ExposureNone:
		return 1
	default:
		return 0
	}
}

// Ancestors walks Parents transitively, nearest first. Cycles are ignored
// rather than fatal: a malformed graph should degrade, not crash a scan.
func (g *Graph) Ancestors(id string) []*Asset {
	idx := g.ByID()
	seen := map[string]bool{id: true}
	var out []*Asset
	queue := []string{id}
	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		a, ok := idx[cur]
		if !ok {
			continue
		}
		for _, p := range a.Parents {
			if seen[p] {
				continue
			}
			seen[p] = true
			if pa, ok := idx[p]; ok {
				out = append(out, pa)
				queue = append(queue, p)
			}
		}
	}
	return out
}
