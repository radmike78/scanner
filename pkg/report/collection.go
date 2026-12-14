package report

import (
	"bytes"
	"crypto/sha256"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"regexp"
	"slices"
	"strings"
	"time"
)

// Collection imports are an unsigned producer step. Bind the entire source
// snapshot before looking up any asset. Never synthesize a scanner run.
type collection struct {
	Schema   string      `json:"schema"`
	Snapshot string      `json:"snapshot_sha256"`
	Items    []collected `json:"items"`
}
type collected struct {
	Asset     string           `json:"asset"`
	Pod       *podExport       `json:"pod,omitempty"`
	Guest     *guestExport     `json:"guest,omitempty"`
	Inference *inferenceExport `json:"inference,omitempty"`
}

func CollectEvidence(snapshotReader, input io.Reader) ([]byte, error) {
	return CollectWithPackages(snapshotReader, input, nil)
}

// CollectWithPackages accepts a caller-opened local export for one exact
// guest. No management or evidence field can select a path.
func CollectWithPackages(snapshotReader, input, packages io.Reader) ([]byte, error) {
	s, digest, err := readSnapshot(snapshotReader, false)
	if err != nil {
		return nil, err
	}
	if _, err = s.assess(""); err != nil {
		return nil, err
	}
	raw, err := boundedRead(input, maxSnapshotBytes)
	var doc collection
	if err != nil || checkComplexity(raw) != nil || json.Unmarshal(raw, &doc, json.RejectUnknownMembers(true)) != nil || doc.Schema != "krino.collection/v1" || doc.Snapshot != digest || len(doc.Items) == 0 || len(doc.Items) > len(s.Assets) {
		return nil, errors.New("invalid collection or snapshot binding")
	}
	if packages != nil {
		if len(doc.Items) != 1 || doc.Items[0].Guest == nil || !doc.Items[0].Guest.readPackages(packages) {
			return nil, invalidPosture
		}
	} else {
		for _, item := range doc.Items {
			if item.Guest != nil && item.Guest.Export != nil {
				return nil, invalidPosture
			}
		}
	}
	byID := map[string]*workload{}
	for i := range s.Assets {
		byID[s.Assets[i].ID] = &s.Assets[i]
	}
	hash := fmt.Sprintf("%x", sha256.Sum256(raw))
	seen := map[[3]string]bool{}
	for _, w := range s.Assets {
		if p := w.Posture; p != nil {
			if c := p.Cluster; c != nil && c.Inventory != nil {
				seen[[3]string{"pod", c.Cluster, c.Inventory.UID}] = true
			}
			if h := p.Host; h != nil && h.Machine != nil {
				seen[[3]string{h.Platform, h.Machine.Source, h.Machine.ID}] = true
			}
		}
	}
	for i, item := range doc.Items {
		w := byID[item.Asset]
		if w == nil {
			return nil, errors.New("unknown or repeated collection asset")
		}
		delete(byID, item.Asset)
		if w.Posture == nil {
			w.Posture = &Posture{}
		}
		p := w.Posture
		var ok bool
		switch {
		case item.Pod != nil && item.Guest == nil && item.Inference == nil && p.Cluster == nil:
			p.Cluster, ok = item.Pod.project(s.Captured, seen)
		case item.Guest != nil && item.Pod == nil && item.Inference == nil && p.Host == nil:
			p.Host, ok = item.Guest.project(seen)
		case item.Inference != nil && item.Pod == nil && item.Guest == nil && p.AI == nil:
			p.AI, ok = item.Inference.project()
		}
		if !ok || p.Collection != "" {
			return nil, fmt.Errorf("invalid, conflicting or repeated workload evidence at item %d", i)
		}
		p.Collection = hash
	}
	return encodeEnriched(s)
}

func encodeEnriched(s *snapshot) ([]byte, error) {
	raw, err := json.Marshal(s, json.Deterministic(true))
	if err != nil || len(raw) > maxSnapshotBytes {
		return nil, invalidPosture
	}
	if _, err = ReadPortfolio(bytes.NewReader(raw), false, ""); err != nil {
		return nil, err
	}
	return raw, nil
}

type podExport struct {
	Cluster string           `json:"cluster"`
	Object  jsontext.Value   `json:"object"`
	Alerts  []jsontext.Value `json:"falco,omitempty"`
}

// A declaration check only. Accept common exported decimal and binary
// quantities. Do not infer scheduling fitness, convert units or round them.
// Unsupported forms (including exponents) are insufficient evidence.
var declaredQuantity = regexp.MustCompile(`^([0-9]+([.][0-9]+)?|[.][0-9]+)([numkMGTPE]|[KMGTPE]i)?$`)

func positiveRequest(raw string) (positive, known bool) {
	if raw == "" {
		return false, true
	}
	if len(raw) > 64 {
		return false, false
	}
	m := declaredQuantity.FindStringSubmatch(raw)
	if m == nil {
		return false, false
	}
	return strings.ContainsAny(m[1], "123456789"), true
}

// An explicit violation dominates incomplete declarations. Passing requires
// positive evidence for regular, init and ephemeral containers.
type allContainers struct{ unknown, failed bool }

func (a *allContainers) observe(v *bool) {
	if v == nil {
		a.unknown = true
	} else if !*v {
		a.failed = true
	}
}
func (a allContainers) result() *bool {
	if a.unknown && !a.failed {
		return nil
	}
	pass := !a.failed
	return &pass
}

type podContainer struct {
	Probe     map[string]jsontext.Value `json:"readinessProbe"`
	Resources struct {
		Requests map[string]string `json:"requests"`
	} `json:"resources"`
	Image    string `json:"image"`
	Security struct {
		Privileged bool  `json:"privileged"`
		Escalation *bool `json:"allowPrivilegeEscalation"`
		ReadOnly   *bool `json:"readOnlyRootFilesystem"`
		NonRoot    *bool `json:"runAsNonRoot"`
		Caps       *struct {
			Drop []string `json:"drop"`
			Add  []string `json:"add"`
		} `json:"capabilities"`
		Windows struct {
			HostProcess bool `json:"hostProcess"`
		} `json:"windowsOptions"`
	} `json:"securityContext"`
}
type podObject struct {
	Version string `json:"apiVersion"`
	Kind    string `json:"kind"`
	Meta    struct {
		UID       string    `json:"uid"`
		Namespace string    `json:"namespace"`
		Created   time.Time `json:"creationTimestamp"`
	} `json:"metadata"`
	Spec struct {
		Token   *bool `json:"automountServiceAccountToken"`
		PID     bool  `json:"hostPID"`
		IPC     bool  `json:"hostIPC"`
		Network bool  `json:"hostNetwork"`
		Volumes []struct {
			Path *struct{} `json:"hostPath"`
		} `json:"volumes"`
		Containers []podContainer `json:"containers"`
		Init       []podContainer `json:"initContainers"`
		Ephemeral  []podContainer `json:"ephemeralContainers"`
		Security   struct {
			NonRoot *bool `json:"runAsNonRoot"`
			Windows struct {
				HostProcess bool `json:"hostProcess"`
			} `json:"windowsOptions"`
		} `json:"securityContext"`
	} `json:"spec"`
}
type alert struct {
	Rule     string    `json:"rule"`
	Time     time.Time `json:"time"`
	Priority string    `json:"priority"`
	Fields   struct {
		Cluster   string `json:"k8s.cluster.name"`
		Namespace string `json:"k8s.ns.name"`
		UID       string `json:"k8s.pod.uid"`
	} `json:"output_fields"`
}
type PodInventory struct {
	Pinned       *bool    `json:"digest_pinned,omitempty"`
	Requests     *bool    `json:"requests_declared,omitempty"`
	Token        *bool    `json:"token_automount,omitempty"`
	NonRoot      *bool    `json:"non_root,omitempty"`
	CapLimit     *bool    `json:"cap_limit,omitempty"`
	ReadOnly     *bool    `json:"read_only_root,omitempty"`
	Ready        *bool    `json:"readiness_configured,omitempty"`
	Escalation   *bool    `json:"privilege_gain,omitempty"`
	ImageDigests []string `json:"image_digests,omitempty"`
	Unresolved   int      `json:"unresolved,omitempty"`
	UID          string   `json:"uid"`
	Containers   int      `json:"containers"`
	Alerts       *int     `json:"falco_alerts,omitempty"`
	Urgent       int      `json:"urgent_alerts,omitempty"`
}

func (e *podExport) project(at time.Time, seen map[[3]string]bool) (*ClusterEvidence, bool) {
	var p podObject
	if json.Unmarshal(e.Object, &p) != nil || p.Version != "v1" || p.Kind != "Pod" || !label(e.Cluster) || !label(p.Meta.Namespace) || !label(p.Meta.UID) || p.Meta.Created.IsZero() || p.Meta.Created.After(at) || len(p.Spec.Containers) == 0 || len(e.Alerts) > 4096 {
		return nil, false
	}
	key := [3]string{"pod", e.Cluster, p.Meta.UID}
	if seen[key] {
		return nil, false
	}
	seen[key] = true
	inv := &PodInventory{UID: p.Meta.UID}
	spec := p.Spec
	requestsKnown := true
	pinned, requests, ready, escalation, allDeclared := true, true, true, false, true
	for _, ctr := range spec.Containers {
		for _, k := range []string{"cpu", "memory"} {
			positive, known := positiveRequest(ctr.Resources.Requests[k])
			requestsKnown = requestsKnown && known
			requests = requests && positive
		}
		handlers := 0
		for _, k := range []string{"httpGet", "exec", "grpc", "tcpSocket"} {
			var handler map[string]jsontext.Value
			if raw, ok := ctr.Probe[k]; ok && json.Unmarshal(raw, &handler) == nil && len(handler) > 0 {
				handlers++
			}
		}
		ready = ready && handlers == 1
	}
	host := spec.Network || spec.PID || spec.IPC || spec.Security.Windows.HostProcess
	for _, v := range spec.Volumes {
		host = host || v.Path != nil
	}
	inv.Token = spec.Token
	var nonRoot, caps, ro allContainers
	for _, group := range [][]podContainer{spec.Containers, spec.Init, spec.Ephemeral} {
		for _, ctr := range group {
			if !label(ctr.Image) {
				return nil, false
			}
			inv.Containers++
			run := ctr.Security.NonRoot
			if run == nil {
				run = spec.Security.NonRoot
			}
			nonRoot.observe(run)
			ro.observe(ctr.Security.ReadOnly)
			var limit *bool
			if c := ctr.Security.Caps; c != nil {
				invalidAdd := slices.ContainsFunc(c.Add, func(s string) bool { return s != "NET_BIND_SERVICE" })
				if c.Drop != nil || invalidAdd {
					ok := slices.Contains(c.Drop, "ALL") && !invalidAdd
					limit = &ok
				}
			}
			caps.observe(limit)
			name, digest, has := strings.Cut(ctr.Image, "@sha256:")
			pinned = pinned && has && name != "" && validDigest(digest)
			if ctr.Security.Escalation == nil {
				allDeclared = false
			} else if *ctr.Security.Escalation {
				escalation = true
			}
			host = host || ctr.Security.Privileged || ctr.Security.Windows.HostProcess
		}
	}
	inv.NonRoot, inv.CapLimit, inv.ReadOnly = nonRoot.result(), caps.result(), ro.result()
	inv.Pinned = &pinned
	if requestsKnown {
		inv.Requests = &requests
	}
	inv.Ready = &ready
	if allDeclared || escalation {
		inv.Escalation = &escalation
	}
	if e.Alerts != nil {
		n := len(e.Alerts)
		inv.Alerts = &n
		for _, raw := range e.Alerts {
			var a alert
			if json.Unmarshal(raw, &a) != nil || !label(a.Rule) || a.Time.Before(p.Meta.Created) || a.Time.After(at) || a.Fields.Cluster != e.Cluster || a.Fields.UID != p.Meta.UID || a.Fields.Namespace != p.Meta.Namespace {
				return nil, false
			}
			switch a.Priority {
			case "Emergency", "Alert", "Critical":
				inv.Urgent++
			case "Error", "Warning", "Notice", "Informational", "Debug":
			default:
				return nil, false
			}
		}
	}
	return &ClusterEvidence{Cluster: e.Cluster, Namespace: p.Meta.Namespace, HostAccess: &host, Inventory: inv}, true
}

func (a *assessment) podInventory(c *ClusterEvidence) bool {
	i := c.Inventory
	if i == nil {
		return true
	}
	if !validDigest(a.workload.Posture.Collection) || !label(i.UID) || c.Cluster == "" || c.Namespace == "" || i.Containers < 1 || i.Containers > 1024 || i.Urgent < 0 || i.Alerts == nil && i.Urgent != 0 {
		return false
	}
	if i.Unresolved < 0 || i.Unresolved > i.Containers || len(i.ImageDigests) > i.Containers-i.Unresolved {
		return false
	}
	for n, img := range i.ImageDigests {
		if !sourceHash.MatchString(img) || n > 0 && i.ImageDigests[n-1] >= img {
			return false
		}
	}
	if len(i.ImageDigests) > 0 || i.Unresolved > 0 {
		state := "reported"
		if i.Unresolved > 0 {
			state = "missing"
		}
		a.add("Runtime image identity", state, fmt.Sprintf("%d distinct reported SHA-256 IDs · %d unresolved containers", len(i.ImageDigests), i.Unresolved), "Confirm registry manifest identity separately. Runtime IDs may identify image configurations.")
	}
	a.add("Pod inventory", "reported", fmt.Sprintf("%s · %d declared containers", i.UID, i.Containers), "Confirm the pod UID and include init and ephemeral containers in assessment.")
	state, detail := "missing", "No event export"
	if i.Alerts != nil {
		if *i.Alerts < i.Urgent || *i.Alerts > 4096 {
			return false
		}
		if *i.Alerts > 0 {
			state = "review"
		}
		detail = fmt.Sprintf("%d alert records · %d critical or higher", *i.Alerts, i.Urgent)
	}
	a.add("Falco runtime evidence", state, detail, "Verify alert records, sensor health, gaps and event loss independently. Silence cannot establish coverage.")
	return true
}

// Vendor inventory identifies the VM. Guest inventory identifies installed
// software. Neither a power state nor a running guest implies patch currency.
type guestExport struct {
	Page     jsontext.Value `json:"management_page,omitempty"`
	Export   *PackageExport `json:"package_export,omitempty"`
	omitted  int
	Platform string         `json:"platform"`
	Source   string         `json:"source"`
	ID       string         `json:"id"`
	Object   jsontext.Value `json:"object,omitempty"`
	OS       string         `json:"os"`
	Release  string         `json:"release"`
	Packages []installed    `json:"installed"`
	Advisory string         `json:"advisory,omitempty"`
	Required []installed    `json:"required,omitempty"`
}
type installed struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}
type MachineInventory struct {
	Export   *PackageExport `json:"package_export,omitempty"`
	Omitted  int            `json:"noninstalled_records,omitempty"`
	Source   string         `json:"source"`
	ID       string         `json:"id"`
	Required int            `json:"required"`
	Absent   int            `json:"absent"`
}

func (e *guestExport) matches() bool {
	switch e.Platform {
	case "physical":
		return len(e.Object) == 0
	case "vmware":
		var vm struct {
			ID string `json:"vm"`
		}
		return json.Unmarshal(e.Object, &vm) == nil && vm.ID == e.ID
	case "nutanix":
		var vm struct {
			Meta struct {
				ID   string `json:"uuid"`
				Kind string `json:"kind"`
			} `json:"metadata"`
		}
		return json.Unmarshal(e.Object, &vm) == nil && vm.Meta.ID == e.ID && vm.Meta.Kind == "vm"
	case "openshift_virtualization":
		var vm struct {
			Version string `json:"apiVersion"`
			Kind    string `json:"kind"`
			Meta    struct {
				ID        string `json:"uid"`
				Namespace string `json:"namespace"`
			} `json:"metadata"`
		}
		return json.Unmarshal(e.Object, &vm) == nil && vm.Version == "kubevirt.io/v1" && vm.Kind == "VirtualMachine" && vm.Meta.ID == e.ID && label(vm.Meta.Namespace)
	}
	return false
}
func (e *guestExport) project(seen map[[3]string]bool) (*HostEvidence, bool) {
	k := [3]string{e.Platform, e.Source, e.ID}
	if !label(e.Source) || !label(e.ID) || !label(e.Release) || !e.selectMachine() || seen[k] || len(e.Packages) == 0 || len(e.Packages) > 10000 || len(e.Required) > 512 || (len(e.Required) > 0) != (e.Advisory != "") {
		return nil, false
	}
	seen[k] = true
	m := &MachineInventory{Export: e.Export, Omitted: e.omitted, Source: e.Source, ID: e.ID, Required: len(e.Required)}
	records := map[installed]bool{}
	for _, p := range e.Packages {
		if !label(p.Name) || !label(p.Version) || records[p] {
			return nil, false
		}
		records[p] = true
	}
	required := map[installed]bool{}
	for _, p := range e.Required {
		if !label(p.Name) || !label(p.Version) || required[p] {
			return nil, false
		}
		required[p] = true
		if !records[p] {
			m.Absent++
		}
	}
	n := len(records)
	return &HostEvidence{OS: e.OS, Platform: e.Platform, Release: e.Release, Packages: &n, Advisory: e.Advisory, Machine: m}, true
}

func (a *assessment) machine(h *HostEvidence) bool {
	m := h.Machine
	if m == nil {
		return true
	}
	vm := slices.Contains([]string{"vm", "running_vm", "vm_disk", "virtual_machine"}, a.workload.Kind)
	if !validDigest(a.workload.Posture.Collection) || !label(m.Source) || !label(m.ID) || m.Required < 0 || m.Required > 512 || m.Absent < 0 || m.Absent > m.Required || (m.Required > 0) != (h.Advisory != "") || h.Platform == "unspecified" || vm && h.Platform == "physical" || a.workload.Kind == "physical" && h.Platform != "physical" {
		return false
	}
	if m.Export != nil {
		if !m.Export.valid(h.OS) || h.Packages == nil || *h.Packages < 1 || *h.Packages > 10000 || m.Omitted < 0 || m.Omitted > 10000-*h.Packages {
			return false
		}
		a.add("Offline package export", "reported", fmt.Sprintf("%s · %d installed · %d noninstalled or superseded · SHA-256 %s", m.Export.Format, *h.Packages, m.Omitted, m.Export.Digest), "Verify the source and capture date. Inventory does not establish patch currency or full software coverage.")
	} else if m.Omitted != 0 {
		return false
	}
	a.add("Machine identity", "reported", m.Source+" · "+m.ID, "Verify the mapping from the management plane to the guest inventory.")
	if m.Required > 0 {
		state := "reported"
		if m.Absent > 0 {
			state = "review"
		}
		a.add("Baseline packages", state, fmt.Sprintf("%d of %d exact package versions absent · %s", m.Absent, m.Required, h.Advisory), "Check vendor backports, cumulative updates and supersedence before patching. A version mismatch does not establish vulnerability.")
	}
	return true
}
