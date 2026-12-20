package integrate

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"github.com/radmike78/scanner/pkg/kube"
	"github.com/radmike78/scanner/pkg/kubeclient"
)

// Inventory is what a cluster scan reads from the API.
type Inventory struct {
	// Images are the distinct images running, by digest where the kubelet
	// reported one, otherwise by the reference in the pod spec.
	Images []RunningImage
	// Objects are the cluster objects, in the form krino plan --k8s reads.
	Objects *kube.Objects
	// Raw holds replay records, including reduced controller and namespace
	// projections. Treat exports as private inventory, never apply them.
	Raw []json.RawMessage
	// Gaps are what could not be read, and why.
	Gaps []string
}

// RunningImage is one image and where it runs.
type RunningImage struct {
	Ref string `json:"ref"`
	// Digest is set when a pod's status reported it: that is the exact
	// image running, which a tag may no longer point at.
	Digest string   `json:"digest,omitempty"`
	Pods   []string `json:"pods"`
}

// PullRef is the reference to scan: by digest when known.
func (r RunningImage) PullRef() string {
	if r.Digest == "" || strings.Contains(r.Ref, "@") {
		return r.Ref
	}
	repo := r.Ref
	// Strip a tag, but not a registry port: the tag is after the last slash.
	if i := strings.LastIndex(repo, ":"); i > strings.LastIndex(repo, "/") {
		repo = repo[:i]
	}
	return repo + "@" + r.Digest
}

type source struct {
	path  string
	group string
	what  string
	need  bool // required for a scan
}

var sources = []source{
	{"/api/v1/pods", "", "pods", true},
	{"/api/v1/namespaces", "", "namespaces", false},
	{"/api/v1/services", "", "services", true},
	{"/api/v1/serviceaccounts", "", "service accounts", true},
	{"/apis/apps/v1/deployments", "apps", "deployments", false},
	{"/apis/apps/v1/statefulsets", "apps", "statefulsets", false},
	{"/apis/apps/v1/daemonsets", "apps", "daemonsets", false},
	{"/apis/apps/v1/replicasets", "apps", "replicasets", false},
	{"/apis/batch/v1/jobs", "batch", "jobs", false},
	{"/apis/batch/v1/cronjobs", "batch", "cronjobs", false},
	{"/apis/networking.k8s.io/v1/ingresses", "networking.k8s.io", "ingresses", false},
	{"/apis/route.openshift.io/v1/routes", "route.openshift.io", "routes", false},
	{"/apis/gateway.networking.k8s.io/v1/httproutes", "gateway.networking.k8s.io", "HTTPRoutes", false},
	{"/apis/rbac.authorization.k8s.io/v1/roles", "rbac.authorization.k8s.io", "roles", false},
	{"/apis/rbac.authorization.k8s.io/v1/rolebindings", "rbac.authorization.k8s.io", "role bindings", false},
	{"/apis/rbac.authorization.k8s.io/v1/clusterroles", "rbac.authorization.k8s.io", "cluster roles", false},
	{"/apis/rbac.authorization.k8s.io/v1/clusterrolebindings", "rbac.authorization.k8s.io", "cluster role bindings", false},
}

// Collect reads a cluster's workloads, exposure and (when permitted) RBAC.
// It only ever lists; it never reads Secrets. A list that is refused is a
// gap in the inventory, reported as one, and a required one stops the scan.
func Collect(ctx context.Context, c *kubeclient.Client) (*Inventory, error) {
	return collectInventory(ctx, c, false)
}

// CollectWithPolicies additionally requests the optional read-only policy
// inventory. The normal reader grant is unchanged. Never infer absence or
// effective enforcement from a denied, malformed, or partial policy list.
func CollectWithPolicies(ctx context.Context, c *kubeclient.Client) (*Inventory, error) {
	return collectInventory(ctx, c, true)
}

func collectInventory(ctx context.Context, c *kubeclient.Client, policies bool) (*Inventory, error) {
	inv := &Inventory{Objects: kube.NewObjects()}
	groups, err := c.Groups(ctx)
	if err != nil {
		return nil, err
	}
	for _, s := range sources {
		if !groups[s.group] {
			continue
		}
		items, err := c.List(ctx, s.path)
		if err != nil {
			if s.need {
				return nil, fmt.Errorf("listing %s: %w (run krino integrate check to see what is missing)", s.what, err)
			}
			if kubeclient.IsForbidden(err) {
				inv.Gaps = append(inv.Gaps, "not permitted to list "+s.what+": that part of the plan is missing")
			} else {
				inv.Gaps = append(inv.Gaps, "could not list "+s.what)
			}
			continue
		}
		for _, it := range items {
			it, err = reduceObject(s.path, it)
			if err != nil || inv.Objects.AddObject(it) != nil {
				inv.Gaps = append(inv.Gaps, "could not read one of the "+s.what)
				continue
			}
			inv.Raw = append(inv.Raw, it)
		}
	}
	if policies {
		if !groups["networking.k8s.io"] || !collectPolicies(ctx, c, inv) {
			inv.Gaps = append(inv.Gaps, "network policy coverage unavailable or incomplete")
		}
	}
	inv.Images = images(inv.Objects)
	return inv, nil
}

// images lists the distinct images the pods run.
func images(o *kube.Objects) []RunningImage {
	byKey := map[string]*RunningImage{}
	for _, p := range o.Pods {
		for _, c := range p.Spec.Containers {
			if c.Image == "" {
				continue
			}
			d := p.ImageIDs[c.Name]
			key := c.Image + "|" + d
			ri, ok := byKey[key]
			if !ok {
				ri = &RunningImage{Ref: c.Image, Digest: d}
				byKey[key] = ri
			}
			ri.Pods = append(ri.Pods, p.Meta.Namespace+"/"+p.Meta.Name)
		}
	}
	out := make([]RunningImage, 0, len(byKey))
	for _, ri := range byKey {
		sort.Strings(ri.Pods)
		out = append(out, *ri)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].PullRef() < out[j].PullRef() })
	return out
}

// ObjectsJSON renders what was read as a Kubernetes List, the same shape
// kubectl get -o json produces, for krino plan --k8s.
func (inv *Inventory) ObjectsJSON() ([]byte, error) {
	return json.MarshalIndent(map[string]any{"apiVersion": "v1", "kind": "List", "items": inv.Raw}, "", "  ")
}
