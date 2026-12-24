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

	"github.com/radmike78/scanner/pkg/contentscan"
	"github.com/radmike78/scanner/pkg/mcpconfig"
	"github.com/radmike78/scanner/pkg/modelfile"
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

	// Config is what the image says about how it runs: the ports it
	// declares, the command it starts. It is evidence for whether a network
	// attack has anything to talk to.
	Config *ImageConfig `json:"config,omitempty"`
	// Facts are properties of the filesystem that change what an attacker can
	// do once in: a shell to run commands with, a package manager to install
	// tools with, setuid programs to climb with.
	Facts *Facts `json:"facts,omitempty"`
	// Binaries are the compiled programs whose build information could be
	// read. Today that is Go binaries, which record their modules and keep a
	// function table the linker has already pruned.
	Binaries []Binary `json:"binaries,omitempty"`

	// Provenance is what the registry holds about who built and signed the
	// image: signatures, provenance attestations, SBOMs.
	Provenance *Provenance `json:"provenance,omitempty"`
	// Lifecycle is the support status of the platforms the image is built
	// on: its OS release, the toolchains that built its programs.
	Lifecycle []Lifecycle `json:"lifecycle,omitempty"`

	// Partial is set when inventory is known to be incomplete (an unreadable
	// LUKS volume, a scan that hit its deadline). Suppression decisions must
	// never be made from partial inventory.
	Partial bool     `json:"partial,omitempty"`
	Gaps    []string `json:"gaps,omitempty"`

	CollectedAt time.Time         `json:"collected_at"`
	Labels      map[string]string `json:"labels,omitempty"`
}

// ImageConfig is the runtime configuration an image declares.
type ImageConfig struct {
	// ExposedPorts are the ports the image declares ("8080/tcp"). Declaring a
	// port is not proof something listens on it, and not declaring one is not
	// proof nothing does; it is the image author's statement of intent.
	ExposedPorts []string `json:"exposed_ports,omitempty"`
	Entrypoint   []string `json:"entrypoint,omitempty"`
	Cmd          []string `json:"cmd,omitempty"`
	WorkingDir   string   `json:"working_dir,omitempty"`
	// Secrets are credentials found in the image's environment and build
	// history while it was being read. They are moved to Facts with the
	// ones found in files; the values themselves are never kept.
	Secrets []contentscan.Hit `json:"-"`
}

// Facts are post-exploitation properties of a filesystem.
type Facts struct {
	// Shells are command interpreters present (/bin/sh, /bin/bash, busybox).
	Shells []string `json:"shells,omitempty"`
	// PackageManagers can install further tools (apt-get, apk, dnf, pip, npm).
	PackageManagers []string `json:"package_managers,omitempty"`
	// NetworkTools can fetch payloads or move data out (curl, wget, nc).
	NetworkTools []string `json:"network_tools,omitempty"`
	// Setuid are files with the setuid or setgid bit, the classic route from
	// a foothold to root inside the container.
	Setuid []string `json:"setuid,omitempty"`
	// FileCapabilities are files carrying Linux file capabilities, which
	// grant privileges without setuid.
	FileCapabilities []string `json:"file_capabilities,omitempty"`
	// Checked is the set of directories looked in, so "no shell" means "no
	// shell in these places" rather than an overclaim.
	Checked []string `json:"checked,omitempty"`
	// Models are the AI model files in the image, with whether loading
	// each one can run code.
	Models []modelfile.File `json:"models,omitempty"`
	// ModelSignatures are the model signature files in the image: what
	// each says its model's files contained when it was signed.
	ModelSignatures []modelfile.Signature `json:"model_signatures,omitempty"`
	// Secrets are credentials left in the image: where each is and what
	// kind of thing it is, never its value. One that a later layer removed
	// is still listed, because it can still be read out of the image.
	Secrets []contentscan.Hit `json:"secrets,omitempty"`
	// Suspicious are signs that something was put in the image to do
	// harm. Each is a reason for a person to look, not a verdict.
	Suspicious []contentscan.Hit `json:"suspicious,omitempty"`
	// MCP are the Model Context Protocol servers an AI application in the
	// image is set up to use, read from its settings files. A server gives
	// a model tools; this is the list of what a model here was handed.
	MCP []mcpconfig.Server `json:"mcp_servers,omitempty"`
}

// Binary is one compiled program with readable build information.
type Binary struct {
	Path      string `json:"path"`
	Language  string `json:"language"` // go
	Toolchain string `json:"toolchain,omitempty"`
	Main      string `json:"main,omitempty"`
	// FunctionCount is how many functions the program contains. Zero means the
	// function table could not be read, in which case nothing can be said
	// about which vulnerable functions it holds.
	FunctionCount int `json:"function_count,omitempty"`
	// Functions is the program's function table. It is used during the scan
	// and not written to the bundle: the verdict it produces travels instead.
	Functions map[string]bool `json:"-"`
}

// Provenance records supply-chain evidence found for an image.
type Provenance struct {
	// Signatures are where signatures were found (a cosign tag, an OCI
	// referrer). Found is not the same as verified.
	Signatures []string `json:"signatures,omitempty"`
	// Attestations are in-toto predicate types attached to the image, such
	// as SLSA provenance or an SPDX SBOM.
	Attestations []string `json:"attestations,omitempty"`
	SBOM         bool     `json:"sbom,omitempty"`
	// Verified is "verified", "failed", or "not_verified" with Detail
	// explaining why (no identity policy given, no verifier installed).
	Verified string `json:"verified"`
	Detail   string `json:"detail"`
	// Checked lists what was looked at, so "none found" has a scope.
	Checked []string `json:"checked,omitempty"`
}

// Lifecycle is one platform's support status.
type Lifecycle struct {
	Product string `json:"product"`
	Cycle   string `json:"cycle"`
	// Runtime is set when this is about a language runtime or toolchain
	// in the image, and not about the operating system it is built on.
	// Behind is set when the runtime is on a supported release line and
	// is not that line's latest release.
	Runtime bool `json:"runtime,omitempty"`
	Behind  bool `json:"behind,omitempty"`
	// Supported is false once security support has ended.
	Supported bool `json:"supported"`
	// SecurityUntil is when regular security support ends; EOL when all
	// support ends. Empty when the source gives none.
	SecurityUntil string `json:"security_until,omitempty"`
	EOL           string `json:"eol,omitempty"`
	Latest        string `json:"latest,omitempty"`
	Detail        string `json:"detail"`
	Source        string `json:"source"`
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
	// IndexDigest is the multi-architecture index the image was selected
	// from, when there was one. Other tools often record this one, so it is
	// kept to recognise their reports as being about the same image.
	IndexDigest string `json:"index_digest,omitempty"`
}

// Platform is the OS the inventory came from.
type Platform struct {
	OS            string `json:"os"`                       // linux, windows
	Architecture  string `json:"architecture,omitempty"`   // amd64, arm64
	Distro        string `json:"distro,omitempty"`         // rhel, alpine, debian, ubuntu, wolfi
	DistroVersion string `json:"distro_version,omitempty"` // 9.4, 3.20
	// ContentSets are the Red Hat repositories an image's rpms were
	// installed from (rhel-9-for-x86_64-baseos-rpms), as Red Hat's build
	// system records them in /root/buildinfo. They decide which product's
	// advisories apply: a package from the OpenShift repository is fixed
	// by OpenShift advisories, not RHEL ones.
	ContentSets []string `json:"content_sets,omitempty"`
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

// NetworkSelection counts matching policies, without asserting effective protection.
type NetworkSelection struct {
	Ingress int `json:"ingress"`
	Egress  int `json:"egress"`
}

// Workload is the Kubernetes/OpenShift placement of a live asset. It drives
// exposure scoring, so it is deliberately part of the core model rather than an
// annotation bag.
type Workload struct {
	NetworkSelection *NetworkSelection `json:"network_selection,omitempty"`
	Cluster          string            `json:"cluster,omitempty"`
	Namespace        string            `json:"namespace,omitempty"`
	Kind             string            `json:"kind,omitempty"` // Pod, VirtualMachineInstance
	Name             string            `json:"name,omitempty"`
	UID              string            `json:"uid,omitempty"`
	Node             string            `json:"node,omitempty"`
	ServiceAccount   string            `json:"service_account,omitempty"`

	// Exposure is how reachable this workload is. Resolved from Service and
	// Ingress/Route objects by the control plane, not guessed by the agent.
	Exposure Exposure `json:"exposure,omitempty"`

	// Privileged, HostPID, HostNetwork raise the blast radius of any finding
	// that turns out to be reachable.
	Privileged  bool `json:"privileged,omitempty"`
	HostPID     bool `json:"host_pid,omitempty"`
	HostNetwork bool `json:"host_network,omitempty"`

	// RunAsRoot is true when the pod spec does not prevent the container
	// from running as UID 0 and the image's user is root.
	RunAsRoot bool `json:"run_as_root,omitempty"`
	// RunAsUser is the UID the pod spec sets, empty when it leaves the
	// image's user in force.
	RunAsUser string `json:"run_as_user,omitempty"`
	// RunAsNonRoot is set when the pod spec requires a non-root user.
	RunAsNonRoot bool `json:"run_as_non_root,omitempty"`
	// HostPath lists node directories mounted into the container.
	HostPath []string `json:"host_path,omitempty"`
	// AddedCapabilities are Linux capabilities added beyond the runtime
	// default (NET_ADMIN, SYS_ADMIN, ...).
	AddedCapabilities []string `json:"added_capabilities,omitempty"`
	// Secrets are the Secret objects mounted or injected into the container.
	// Names only: Krino never reads a Secret's contents.
	Secrets []string `json:"secrets,omitempty"`
	// Identity is what the workload can do in the cluster with its service
	// account token. It is the bridge from "code ran in a container" to
	// "the attacker now controls part of the cluster".
	Identity *Identity `json:"identity,omitempty"`
}

// Identity is a workload's effective cluster permissions.
type Identity struct {
	ServiceAccount string `json:"service_account"`
	// TokenMounted is whether the token is mounted into the container at
	// all. Permissions a container cannot present are not its permissions.
	TokenMounted bool    `json:"token_mounted"`
	Grants       []Grant `json:"grants,omitempty"`
	// Risks are the grants that matter to an attacker, stated plainly.
	Risks []string `json:"risks,omitempty"`
	// Known is false when no RBAC data was supplied, which is different
	// from a service account with no permissions.
	Known bool `json:"known"`
}

// Grant is one RBAC rule in effect for an identity.
type Grant struct {
	// Namespace is empty for cluster-wide grants.
	Namespace string   `json:"namespace,omitempty"`
	Verbs     []string `json:"verbs"`
	Resources []string `json:"resources"`
	Via       string   `json:"via"` // "ClusterRoleBinding/x -> ClusterRole/y"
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
// TypeRuntime is the type of a language runtime found by its own version
// file, where no package manager installed it: Node.js, Python or Java
// unpacked under /usr/local or /opt, or a Go toolchain.
const TypeRuntime = "runtime"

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
	// Module is the RHEL 8 module stream an rpm came from
	// (nodejs:18:8090020231019152822:a75119d5). A modular package is fixed by
	// advisories for its stream, never by the non-modular build's.
	Module string `json:"module,omitempty"`
	// Arch preserves the native package architecture (amd64, x86_64, all, noarch).
	Arch string `json:"arch,omitempty"`
	// ManagedBy names the OS package that installed this one, for a
	// language package or program shipped by the distribution
	// ("rpm:python3-urllib3"). Distributions backport fixes without changing
	// the upstream version, so such a package is judged by the
	// distribution's advisories for its OS package, not by upstream's.
	ManagedBy string `json:"managed_by,omitempty"`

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
	// Essential marks a package the distribution says the system cannot
	// work without (dpkg Essential: yes, or Priority: required). "Remove
	// it" is never advice for one of these.
	Essential bool `json:"essential,omitempty"`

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

// OS reports whether this is the lifecycle of the operating system
// release an image is built on, as against a language runtime or a
// toolchain inside it.
func (l Lifecycle) OS() bool { return !l.Runtime && l.Product != "go" }
