package report

import (
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/radmike78/scanner/pkg/asset"
)

// Posture is optional saved evidence. It never contributes to advisory counts,
// scanner agreement or independent verification of a remediation.
type Posture struct {
	Worker     *WorkerEvidence   `json:"evaluation_worker,omitempty"`
	Collection string            `json:"collection_sha256,omitempty"`
	Cluster    *ClusterEvidence  `json:"kubernetes,omitempty"`
	Host       *HostEvidence     `json:"host,omitempty"`
	AI         *AIEvidence       `json:"ai,omitempty"`
	Controls   []ControlEvidence `json:"controls,omitempty"`
}
type ClusterEvidence struct {
	Inventory  *PodInventory           `json:"inventory,omitempty"`
	Cluster    string                  `json:"cluster,omitempty"`
	Namespace  string                  `json:"namespace,omitempty"`
	Exposure   string                  `json:"exposure,omitempty"`
	Network    *asset.NetworkSelection `json:"network_selection,omitempty"`
	RBACRisks  *int                    `json:"rbac_risks,omitempty"`
	HostAccess *bool                   `json:"host_access,omitempty"`
}
type HostEvidence struct {
	Machine  *MachineInventory `json:"machine,omitempty"`
	OS       string            `json:"os"`
	Platform string            `json:"platform"`
	Release  string            `json:"release,omitempty"`
	Packages *int              `json:"packages,omitempty"`
	Patch    string            `json:"patch_status,omitempty"`
	Advisory string            `json:"vendor_advisory,omitempty"`
}
type AIEvidence struct {
	Inventory      *InferenceInventory `json:"inventory,omitempty"`
	GPU            string              `json:"gpu,omitempty"`
	Driver         string              `json:"driver,omitempty"`
	CUDA           string              `json:"cuda,omitempty"`
	Public         *bool               `json:"public_inference,omitempty"`
	Authentication *bool               `json:"authentication,omitempty"`
	Models         []ModelEvidence     `json:"models"`
}
type ModelEvidence struct {
	Measurement *ModelMeasurement `json:"dsse_measurement,omitempty"`
	Name        string            `json:"name"`
	Format      string            `json:"format"`
	Digest      string            `json:"sha256,omitempty"`
	Signature   string            `json:"signature,omitempty"`
	Provenance  string            `json:"provenance_sha256,omitempty"`
}
type ControlEvidence struct {
	Approval  string `json:"approval_sha256,omitempty"`
	Framework string `json:"framework"`
	ID        string `json:"id"`
	Method    string `json:"method"`
	Result    string `json:"result"`
	Digest    string `json:"evidence_sha256,omitempty"`
	Until     string `json:"until,omitempty"`
}
type Check struct {
	App    string `json:"application"`
	Asset  string `json:"asset"`
	Kind   string `json:"kind"`
	Topic  string `json:"topic"`
	Status string `json:"status"`
	Detail string `json:"detail"`
	Action string `json:"recommendation"`
}

func nativePosture(a asset.Asset) *Posture {
	if w := a.Workload; w != nil && a.Kind == asset.KindRunningContainer {
		c := &ClusterEvidence{Cluster: w.Cluster, Namespace: w.Namespace, Exposure: string(w.Exposure), Network: w.NetworkSelection}
		if w.Privileged || w.HostPID || w.HostNetwork || len(w.HostPath) > 0 {
			v := true
			c.HostAccess = &v
		}
		if w.Identity != nil && w.Identity.Known {
			n := len(w.Identity.Risks)
			c.RBACRisks = &n
		}
		return &Posture{Cluster: c}
	}
	if (a.Kind == asset.KindRunningVM || a.Kind == asset.KindVMDisk || a.Kind == asset.KindNode) && (a.Platform.OS == "windows" || a.Platform.OS == "linux") {
		p := a.Platform
		h := &HostEvidence{OS: p.OS, Platform: "unspecified", Release: strings.TrimSpace(p.Distro + " " + p.DistroVersion)}
		if p.IsWindows() && p.Build != "" {
			h.Release = p.Build + "." + strconv.Itoa(p.UBR)
		}
		if len(a.Packages) > 0 {
			count := len(a.Packages)
			h.Packages = &count
		}
		return &Posture{Host: h}
	}
	return nil
}

func validDigest(s string) bool   { return sourceHash.MatchString(s) && s != strings.Repeat("0", 64) }
func optionalLabel(s string) bool { return s == "" || label(s) }
func supplied(s string) string {
	if s == "" {
		return "unknown"
	}
	return s
}

var invalidPosture = errors.New("invalid workload profile, control evidence or evidence limits")

type assessment struct {
	workload workload
	checks   []Check
}

func (a *assessment) add(topic, status, detail, action string) {
	w := a.workload
	a.checks = append(a.checks, Check{w.App, w.ID, w.Kind, topic, status, detail, action})
}

func (s *snapshot) assess(scope string) ([]Check, error) {
	var out []Check
	count := 0
	for _, w := range s.Assets {
		p := w.Posture
		if p == nil {
			continue
		}
		a := assessment{workload: w}
		if p.Worker != nil && !a.worker(p.Worker) || p.Cluster != nil && !a.cluster(p.Cluster) || p.Host != nil && !a.host(p.Host) || p.AI != nil && !a.ai(p.AI) || !a.controls(p.Controls, s.Captured) || len(a.checks) == 0 {
			return nil, invalidPosture
		}
		if p.Collection != "" {
			if !validDigest(p.Collection) {
				return nil, invalidPosture
			}
			a.add("Collection evidence", "reported", p.Collection, "Retain the exact source collection and verify its origin separately.")
		}
		count += len(a.checks)
		if count > 10000 {
			return nil, invalidPosture
		}
		if scope == "" || scope == w.App {
			out = append(out, a.checks...)
		}
	}
	return out, nil
}

func (a *assessment) cluster(c *ClusterEvidence) bool {
	if !slices.Contains([]string{"kubernetes", "openshift", "k8s", "running_container"}, a.workload.Kind) || !optionalLabel(c.Cluster) || !optionalLabel(c.Namespace) || !slices.Contains([]string{"", "none", "local", "cluster", "internet"}, c.Exposure) {
		return false
	}
	status := "reported"
	if c.Cluster == "" || c.Namespace == "" {
		status = "missing"
	}
	a.add("Cluster placement", status, supplied(c.Cluster)+" / "+supplied(c.Namespace), "Confirm the inventory scope and namespace.")
	if c.Exposure == "internet" {
		a.add("Network exposure", "review", "Internet route reported", "Confirm ingress authentication and allowed clients.")
	} else {
		a.add("Network exposure", presence(c.Exposure), supplied(c.Exposure), "Verify service and route inventory.")
	}
	if c.Network == nil {
		a.add("Network policies", "missing", "No directional selection evidence", "Request namespace policies and workload labels.")
	} else {
		n := c.Network
		if n.Ingress < 0 || n.Egress < 0 || n.Ingress > 4096 || n.Egress > 4096 {
			return false
		}
		status = "reported"
		if n.Ingress == 0 || n.Egress == 0 {
			status = "review"
		}
		a.add("Network policies", status, fmt.Sprintf("Matching policies in export · ingress %d · egress %d", n.Ingress, n.Egress), "Check rule unions and network provider enforcement separately.")
	}
	if c.RBACRisks == nil {
		a.add("RBAC", "missing", "No grant assessment", "Review role bindings and service account scope.")
	} else {
		if *c.RBACRisks < 0 {
			return false
		}
		status = "reported"
		if *c.RBACRisks > 0 {
			status = "review"
		}
		a.add("RBAC", status, fmt.Sprintf("%d flagged grants in supplied assessment", *c.RBACRisks), "Review the service account and reduce unnecessary grants.")
	}
	a.flag("Host access", c.HostAccess, "Review privileged mode, host namespaces and mounts.")
	return a.podInventory(c)
}

func presence(v string) string {
	if v == "" {
		return "missing"
	}
	return "reported"
}
func (a *assessment) flag(name string, v *bool, action string) {
	if v == nil {
		a.add(name, "missing", "Unknown", action)
	} else if *v {
		a.add(name, "review", "Reported enabled", action)
	} else {
		a.add(name, "reported", "Reported disabled", action)
	}
}

func (a *assessment) host(h *HostEvidence) bool {
	if !slices.Contains([]string{"host", "physical", "node", "vm", "running_vm", "vm_disk", "virtual_machine", "linux_host", "windows_host"}, a.workload.Kind) ||
		!slices.Contains([]string{"windows", "linux"}, h.OS) || !slices.Contains([]string{"vmware", "nutanix", "openshift_virtualization", "physical", "unspecified"}, h.Platform) ||
		!optionalLabel(h.Release) || !optionalLabel(h.Advisory) || !slices.Contains([]string{"", "current", "pending", "unsupported"}, h.Patch) {
		return false
	}
	if a.workload.Kind == "linux_host" && h.OS != "linux" || a.workload.Kind == "windows_host" && h.OS != "windows" {
		return false
	}
	a.add("Operating system", presence(h.Release), h.Platform+" · "+h.OS+" · "+supplied(h.Release), "Confirm edition, architecture and vendor support window.")
	if h.Packages == nil || *h.Packages == 0 {
		a.add("Package inventory", "missing", "No components supplied", "Obtain package or servicing inventory.")
	} else {
		if *h.Packages < 0 {
			return false
		}
		a.add("Package inventory", "reported", strconv.Itoa(*h.Packages)+" supplied entries", "Check inventory completeness against the host or disk snapshot.")
	}
	status := presence(h.Patch)
	if h.Patch == "pending" || h.Patch == "unsupported" {
		status = "review"
	}
	if h.Patch == "current" && h.Advisory == "" {
		status = "missing"
	}
	a.add("Vendor patch status", status, supplied(h.Patch)+" · advisory "+supplied(h.Advisory), "Confirm vendor backports or superseding updates before scheduling a change.")
	return a.machine(h)
}

func (a *assessment) ai(e *AIEvidence) bool {
	if !slices.Contains([]string{"ai", "ai_workload", "ai_model", "ai_inference"}, a.workload.Kind) || !optionalLabel(e.GPU) || !optionalLabel(e.Driver) || !optionalLabel(e.CUDA) || len(e.Models) > 128 {
		return false
	}
	status := "reported"
	if e.GPU == "" || e.Driver == "" || e.CUDA == "" {
		status = "missing"
	}
	a.add("Accelerator inventory", status, supplied(e.GPU)+" · driver "+supplied(e.Driver)+" · CUDA "+supplied(e.CUDA), "Compare with approved vendor advisories and package findings.")
	a.flag("Public inference", e.Public, "Review network scope and restrict public access.")
	if e.Authentication == nil {
		action := "Keep access private until the identity checks on the gateway and direct service are documented. Verify denied requests with a disposable identity."
		a.add("Inference authentication", "missing", "Unknown", action)
	} else if !*e.Authentication {
		action := "Require authenticated access before serving requests. Check direct routes, enforce per-identity quotas and test allowed and denied sessions."
		if e.Public != nil && *e.Public {
			action = "Public service and disabled authentication are both reported. If no gateway enforces identity, unauthorized callers could consume capacity. Restrict the route while restoring sign-in. " + action
		}
		a.add("Inference authentication", "review", "Reported disabled", action+" OWASP API2:2023 and LLM10:2025.")
	} else {
		a.add("Inference authentication", "reported", "Reported enabled", "Validate authorization separately. Test tenant, model and tool permissions with different disposable identities. A successful sign-in alone establishes none of these rights.")
	}
	if len(e.Models) == 0 {
		a.add("Model inventory", "missing", "No artifacts listed", "Collect an inert artifact manifest.")
	}
	seen := map[string]bool{}
	for _, m := range e.Models {
		if !label(m.Name) || seen[m.Name] || !label(m.Format) || m.Digest != "" && !validDigest(m.Digest) || m.Provenance != "" && !validDigest(m.Provenance) || !slices.Contains([]string{"", "verified", "invalid", "unsigned"}, m.Signature) || m.Digest == "" && (m.Signature == "verified" || m.Provenance != "") {
			return false
		}
		seen[m.Name] = true
		status = "reported"
		if m.Digest == "" || m.Provenance == "" || m.Signature == "" {
			status = "missing"
		}
		if m.Signature == "invalid" || m.Signature == "unsigned" || m.objectSerialization() {
			status = "review"
		}
		if v := m.Measurement; v != nil {
			if !validDigest(v.SPKI) || !validDigest(v.Builder) || !validDigest(v.Envelope) || v.Bytes < 1 || v.Bytes > MaxModelBytes || m.Signature != "verified" || !validDigest(m.Provenance) {
				return false
			}
			a.add("Model provenance · "+m.Name, "reported",
				fmt.Sprintf("Producer reports DSSE verification of %d bytes · signer SPKI SHA-256 %s · builder ID SHA-256 %s · envelope SHA-256 %s", v.Bytes, v.SPKI, v.Builder, v.Envelope),
				"Recheck the envelope and artifact against independent trust inputs. A signature does not establish model safety.")
		}
		a.add("Model artifact · "+m.Name, status, m.Format+" · SHA-256 "+supplied(m.Digest)+" · signature claim "+supplied(m.Signature)+" · provenance SHA-256 "+supplied(m.Provenance), m.remediation())
	}
	return a.inference(e)
}

func (m ModelEvidence) objectSerialization() bool {
	return slices.Contains([]string{"pickle", "pkl", "joblib", "pytorch_pickle"}, strings.ToLower(m.Format))
}

// An inventory can include a producer receipt. Replaying a snapshot does
// not authenticate the model or establish that the running service loaded it.
func (m ModelEvidence) remediation() string {
	var action string
	switch {
	case m.Signature == "invalid":
		action = "Isolate the reported invalid artifact. Preserve the bytes and envelope for review. Restore the prior approved model and loader together if the service depends on it."
	case m.Signature == "unsigned":
		action = "Keep the unsigned file inert. Obtain an approved signed build and compare the exact bytes to the signed subject before loading."
	case m.Digest == "" || m.Provenance == "" || m.Signature == "":
		action = "Hold loading. Capture the exact file digest and signed provenance. Check the signer and builder against independently configured trust inputs."
	case m.Measurement == nil:
		action = "The signature claim lacks a measurement receipt. Recheck the original envelope and file with verify-model using an approved public key and builder."
	default:
		action = "Recheck the producer receipt against the original file, envelope and approved trust inputs. Compare the runtime digest after restart."
	}
	if m.objectSerialization() {
		action += " Deserialization could run code even for signed files. Request a reviewed data-only build and test loader and output compatibility in isolation."
	}
	return action + " Guidance · OWASP LLM03:2025."
}

func (a *assessment) controls(items []ControlEvidence, at time.Time) bool {
	if len(items) > 256 {
		return false
	}
	seen := map[[2]string]bool{}
	for _, c := range items {
		k := [2]string{c.Framework, c.ID}
		if seen[k] || !label(c.ID) || !slices.Contains([]string{"DISA STIG", "CIS", "OpenSCAP", "NIST SP 800-53", "NIST SP 800-171", "CMMC", "OSCAL"}, c.Framework) {
			return false
		}
		seen[k] = true
		status := c.Method
		switch c.Method {
		case "oval", "assessment", "poam":
			if !validDigest(c.Digest) || c.Until != "" {
				return false
			}
			switch c.Method {
			case "oval":
				if c.Framework != "OpenSCAP" || !slices.Contains([]string{"true", "false", "unknown", "error", "not evaluated", "not applicable"}, c.Result) {
					return false
				}
			case "assessment":
				if c.Framework != "OSCAL" || !slices.Contains([]string{"satisfied", "not-satisfied"}, c.Result) {
					return false
				}
			case "poam":
				if c.Framework != "OSCAL" || c.Result != "recorded" {
					return false
				}
			}
			status = "review"
		case "automated", "manual":
			status += "_" + c.Result
			if !slices.Contains([]string{"pass", "fail", "inconclusive"}, c.Result) || !validDigest(c.Digest) || c.Until != "" {
				return false
			}
		case "exception":
			end, err := time.Parse(time.DateOnly, c.Until)
			if err != nil || end.Year() < 1 || !validDigest(c.Digest) || c.Result != "" {
				return false
			}
			if !at.Before(end.AddDate(0, 0, 1)) {
				status = "expired"
			}
		case "missing", "independent_review":
			if c.Result != "" || c.Until != "" || c.Digest != "" {
				return false
			}
		default:
			return false
		}
		detail := c.Method
		if c.Approval != "" {
			if !validDigest(c.Approval) || c.Framework != "CIS" && c.Framework != "DISA STIG" || c.Method != "automated" && c.Method != "missing" {
				return false
			}
			detail += " · approval reference " + c.Approval
		}
		if c.Result != "" {
			detail += " · " + c.Result
		}
		if c.Until != "" {
			detail += " through " + c.Until + " UTC at capture"
		}
		if c.Digest != "" {
			detail += " · evidence SHA-256 " + c.Digest
		}
		a.add(c.Framework+" · "+c.ID, status, detail, "Review the original evidence and applicability. No certification is inferred.")
	}
	return true
}
