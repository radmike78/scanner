package report

import (
	"bytes"
	"crypto/sha256"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/radmike78/scanner/pkg/asset"
	"github.com/radmike78/scanner/pkg/plan"
)

// ContextScope comes from the authorized catalog link, never from the upload.
type ContextScope struct {
	Tenant     string `json:"tenant"`
	Link       string `json:"link"`
	Registry   string `json:"registry"`
	Authority  string `json:"authority"`
	Repository string `json:"repository"`
	Manifest   string `json:"manifest"`
	Platform   string `json:"platform"`
	Snapshot   string `json:"snapshot_sha256"`
}

// WorkloadBundle transports exact signed documents. The trust anchor and
// currently approved policy/inventory are separate administrator inputs.
type WorkloadBundle struct {
	PreviewSources     map[string][]byte `json:"preview_sources,omitempty"`
	Document           []byte            `json:"document"`
	Signature          []byte            `json:"signature"`
	Inventory          []byte            `json:"inventory"`
	InventorySignature []byte            `json:"inventory_signature"`
	OperatorKey        []byte            `json:"operator_key"`
	Policy             []byte            `json:"policy"`
}

type WorkloadReview struct {
	FilterInput *plan.SourceInput `json:"seccomp_input,omitempty"`
	// Reviewer observations about this container only. Omission means unknown.
	Ingress           string          `json:"ingress_policy,omitempty"`
	Egress            string          `json:"egress_policy,omitempty"`
	Storage           string          `json:"storage_access,omitempty"`
	SecretMount       bool            `json:"secret_mount_observed,omitempty"`
	AddedCapabilities []string        `json:"added_capabilities,omitempty"`
	Seccomp           string          `json:"seccomp,omitempty"`
	SELinux           string          `json:"selinux,omitempty"`
	Purpose           string          `json:"business_function,omitempty"`
	Reads             string          `json:"read_scope,omitempty"`
	Writes            string          `json:"write_scope,omitempty"`
	Credentials       bool            `json:"credential_access_observed,omitempty"`
	Schema            string          `json:"schema"`
	Scope             ContextScope    `json:"scope"`
	Inventory         string          `json:"inventory_sha256"`
	Policy            string          `json:"policy_sha256"`
	Reviewer          string          `json:"reviewer"`
	Reference         string          `json:"evidence_ref"`
	Observed          time.Time       `json:"observed_at"`
	Expires           time.Time       `json:"expires_at"`
	Pod               string          `json:"pod_uid"`
	Revision          string          `json:"revision"`
	Container         string          `json:"container"`
	Service           string          `json:"service,omitempty"`
	Account           string          `json:"service_account,omitempty"`
	Permissions       []string        `json:"permissions,omitempty"`
	Dependents        []string        `json:"dependent_services,omitempty"`
	Data              string          `json:"data_classification,omitempty"`
	Business          string          `json:"business_impact,omitempty"`
	Exposure          asset.Exposure  `json:"exposure,omitempty"`
	Privileges        string          `json:"privileges,omitempty"`
	FastEPSS          *float64        `json:"public_epss_threshold,omitempty"`
	Findings          []FindingReview `json:"findings,omitempty"`
}

// A reviewer authenticates the scoped conclusion and evidence reference.
// No inference from upstream version ordering or untrusted OpenVEX text.
type FindingReview struct {
	Support       *Support     `json:"support,omitempty"`
	Target        string       `json:"reviewed_vendor_version,omitempty"`
	Advisory      string       `json:"advisory"`
	Component     string       `json:"component"`
	Installed     string       `json:"installed"`
	Package       PackageScope `json:"package_scope"`
	Source        string       `json:"source_package,omitempty"`
	SourceVersion string       `json:"source_version,omitempty"`
	Basis         string       `json:"basis"`
	Reference     string       `json:"evidence_ref"`
	Rationale     string       `json:"rationale"`
	Status        string       `json:"status"`
	Dependency    string       `json:"dependency,omitempty"`
	Function      string       `json:"function_use,omitempty"`
	Control       string       `json:"tested_control,omitempty"`
	Test          string       `json:"test_ref,omitempty"`
	VEX           string       `json:"openvex_sha256,omitempty"`
}

type WorkloadEvidence struct {
	RepairDigest string           `json:"repair_sha256,omitempty"`
	Python       *plan.PythonPlan `json:"python_plan,omitempty"`
	PythonHold   string           `json:"python_hold,omitempty"`
	Files        []FileRepair     `json:"file_repairs,omitempty"`
	FilterEdit   *plan.Edit       `json:"seccomp_preview,omitempty"`
	Safeguards   []Safeguard      `json:"safeguards,omitempty"`
	WorkloadReview
	Application string    `json:"application"`
	Cluster     string    `json:"cluster"`
	Namespace   string    `json:"namespace"`
	HostAccess  bool      `json:"pod_host_access"`
	Operator    string    `json:"operator_sha256"`
	Key         string    `json:"reviewer_sha256"`
	Digest      string    `json:"document_sha256"`
	Captured    time.Time `json:"pod_observed_at"`
	Checked     time.Time `json:"checked_at"`
	Until       time.Time `json:"valid_until"`
}

var linuxCapability = regexp.MustCompile(`^[A-Z][A-Z0-9_]{0,31}$`)
var errContext = errors.New("workload context unavailable, mismatched or expired")

func contextHash(b []byte) string { return fmt.Sprintf("%x", sha256.Sum256(b)) }

// ApplyWorkload is a read-time projection over a fresh portfolio. A replacement
// inventory invalidates the old review, even if the pod UID is unchanged.
func (p *Portfolio) ApplyWorkload(scope ContextScope, current string, input, key io.Reader, now time.Time) error {
	if p.Workload != nil || p.Review != nil || now.IsZero() || p.Digest != scope.Snapshot || !imageHash(scope.Snapshot) ||
		!label(scope.Tenant) || !label(scope.Link) || !label(scope.Authority) || !label(scope.Registry) || !label(scope.Repository) ||
		!scopePlatform.MatchString(scope.Platform) || !strings.HasPrefix(scope.Manifest, "sha256:") || !imageHash(scope.Manifest[7:]) || p.Totals.Assets != 1 || len(p.Coverage) == 0 {
		return errContext
	}
	for _, run := range p.Coverage {
		if run.Asset != scope.Manifest || run.Image != nil && run.Image.Platform != scope.Platform {
			return errContext
		}
	}
	data, err := boundedRead(input, 6<<20)
	var b WorkloadBundle
	if err != nil || json.Unmarshal(data, &b, json.RejectUnknownMembers(true)) != nil || contextHash(b.Inventory) != current {
		return errContext
	}
	doc, fp, err := authenticate(bytes.NewReader(b.Document), bytes.NewReader(b.Signature), key, 128<<10)
	var d WorkloadReview
	if err != nil || json.Unmarshal(doc, &d, json.RejectUnknownMembers(true)) != nil || d.Schema != "krino.workload-review/v1" ||
		d.Scope != scope || d.Inventory != current || d.Policy != contextHash(b.Policy) || !label(d.Reference) || !label(d.Reviewer) ||
		!engineName.MatchString(d.Pod) || !engineName.MatchString(d.Container) || !label(d.Revision) || !optionalLabel(d.Data) ||
		!slices.Contains([]string{"", "selected", "unselected"}, d.Ingress) || !slices.Contains([]string{"", "selected", "unselected"}, d.Egress) ||
		!slices.Contains([]string{"", "read", "read-write"}, d.Storage) ||
		!slices.Contains([]string{"", "unconfined", "runtime-default", "local-profile"}, d.Seccomp) ||
		!slices.Contains([]string{"", "enforcing", "permissive", "disabled"}, d.SELinux) ||
		!optionalLabel(d.Purpose) || !optionalLabel(d.Reads) || !optionalLabel(d.Writes) || !optionalLabel(d.Service) || !optionalLabel(d.Account) || (len(d.Permissions) > 0 && d.Account == "") ||
		!slices.Contains([]asset.Exposure{"", asset.ExposureInternet, asset.ExposureCluster, asset.ExposureLocal, asset.ExposureNone}, d.Exposure) ||
		!(RiskContext{Privileges: d.Privileges, Business: d.Business}).valid() || d.Observed.Before(p.Captured) || d.Observed.After(now) ||
		!now.Before(d.Expires) || d.Expires.After(d.Observed.Add(24*time.Hour)) || d.FastEPSS != nil && (*d.FastEPSS <= 0 || *d.FastEPSS > 0.5) || len(d.Findings) > 128 {
		return errContext
	}
	if len(d.AddedCapabilities) > 16 {
		return errContext
	}
	for i, capability := range d.AddedCapabilities {
		if !linuxCapability.MatchString(capability) || slices.Contains(d.AddedCapabilities[:i], capability) {
			return errContext
		}
	}
	for _, list := range [][]string{d.Permissions, d.Dependents} {
		if len(list) > 16 {
			return errContext
		}
		for _, item := range list {
			if !label(item) {
				return errContext
			}
		}
	}
	pods, err := VerifyPodSnapshot(b.Inventory, b.InventorySignature, b.OperatorKey, b.Policy, now)
	if err != nil || fp == pods.Authentication.KeyDigest || d.Observed.Before(pods.Captured) {
		return errContext
	}
	policy, err := ParsePodPolicy(b.Policy, now)
	if err != nil || policy.Sensor == fp {
		return errContext
	}
	snapshot, _, err := decodeSnapshot(b.Inventory, false)
	if err != nil {
		return errContext
	}
	var pod *ClusterEvidence
	for _, a := range snapshot.Assets {
		c := a.Posture.Cluster
		if c.Inventory.UID == d.Pod && c.Inventory.Unresolved == 0 && slices.Contains(c.Inventory.ImageDigests, scope.Manifest[7:]) {
			pod = c
		}
	}
	if pod == nil {
		return errContext
	}
	until := pods.Authentication.ValidUntil
	if d.Expires.Before(until) {
		until = d.Expires
	}
	ctx := &WorkloadEvidence{Safeguards: safeguards(d), WorkloadReview: d, Application: policy.App, Cluster: policy.Cluster, Namespace: policy.Namespace,
		HostAccess: *pod.HostAccess, Operator: policy.Producer, Key: fp, Digest: contextHash(doc), Captured: pods.Captured, Checked: now.UTC(), Until: until}
	// The registry UI uses Until to retire an open review. Shorten it at
	// evidence transitions, even when the signed pod observation lasts longer.
	// An already expired claim is rendered as a hold by explain.
	capAt := func(deadline time.Time) {
		if now.Before(deadline) && deadline.Before(ctx.Until) {
			ctx.Until = deadline
		}
	}
	capAt(p.Captured.Add(24 * time.Hour))
	if p.workerUntil != nil {
		capAt(*p.workerUntil)
	}
	if p.Research != nil {
		capAt(p.Research.Expires)
	}
	type subject struct{ component, version, advisory string }
	indices := map[subject]int{}
	for i, f := range p.Findings {
		if f.Asset != scope.Manifest || f.Package != nil && f.Package.Platform != scope.Platform {
			return errContext
		}
		for _, e := range f.Evidence {
			if c := e.Context; c != nil && c.Advisory != nil {
				capAt(c.Advisory.Observed.Add(24 * time.Hour))
			}
		}
		indices[subject{f.Component, f.Installed, f.Advisory}] = i
	}
	reviews := map[int]*FindingReview{}
	for i := range d.Findings {
		r := &d.Findings[i]
		idx, ok := indices[subject{r.Component, r.Installed, r.Advisory}]
		if !ok || reviews[idx] != nil || !p.acceptReview(p.Findings[idx], r, now) {
			return errContext
		}
		if r.Basis == "openvex" {
			for _, v := range p.Imports {
				for _, claim := range v.Statements {
					if claim.Advisory == r.Advisory && claim.At.Add(24*time.Hour).Before(ctx.Until) {
						ctx.Until = claim.At.Add(24 * time.Hour)
					}
				}
			}
		}
		if r.Support != nil {
			capAt(r.Support.Until)
		}
		reviews[idx] = r
	}
	if !validatedInputs(d, b.PreviewSources) {
		return errContext
	}
	if in := d.FilterInput; in != nil && strings.HasPrefix(scope.Platform, "linux/") {
		ctx.FilterEdit = in.FilterPreview(b.PreviewSources[in.SHA256], ctx.Namespace, d.Container, scope.Manifest)
	}
	// Mutate only after every scoped assertion passes.
	p.ContextNotice = ""
	p.Workload = ctx
	for i := range p.Findings {
		p.explain(i, reviews[i], now)
	}
	p.previews(b.PreviewSources)
	p.buildCampaigns()
	p.groupFileRepairs(b.PreviewSources)
	p.coordinatePython(b.PreviewSources)
	return nil
}

func (p *Portfolio) acceptReview(f Instance, r *FindingReview, now time.Time) bool {
	if r.Target != "" && (r.Status != "affected" || r.Basis != "vendor_advisory" || r.Target == r.Installed || !vendorVersion.MatchString(r.Target)) || f.Package == nil || !r.Package.valid() || *f.Package != r.Package || !label(r.Reference) || !label(r.Rationale) ||
		!optionalLabel(r.Source) || !optionalLabel(r.SourceVersion) || (r.Source == "") != (r.SourceVersion == "") ||
		!optionalLabel(r.Test) || !optionalLabel(r.Control) || (r.Test == "") != (r.Control == "") ||
		!slices.Contains([]string{"", "direct", "transitive"}, r.Dependency) ||
		!slices.Contains([]string{"", "observed", "unobserved"}, r.Function) ||
		!slices.Contains([]string{"affected", "not_affected", "fixed", "mitigated", "disputed", "unknown"}, r.Status) ||
		r.Status == "mitigated" && r.Test == "" || r.Status == "not_affected" && r.Function == "observed" {
		return false
	}
	if r.Basis != "openvex" {
		return r.VEX == "" && (r.Basis == "vendor_advisory" || r.Basis == "vendor_backport" && r.Source != "" && r.Status == "fixed")
	}
	if !imageHash(r.VEX) {
		return false
	}
	matches := 0
	for _, v := range p.Imports {
		if v.Manifest != f.Asset || v.Sources["openvex"] != r.VEX {
			continue
		}
		for _, s := range v.Statements {
			if s.Advisory != f.Advisory {
				continue
			}
			if s.Status != r.Status || s.At.After(now) || !now.Before(s.At.Add(24*time.Hour)) {
				return false
			}
			matches++
		}
	}
	return matches == 1
}
