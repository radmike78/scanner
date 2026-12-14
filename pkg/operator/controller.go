package operator

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"reflect"
	"time"

	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/util/validation"

	api "github.com/radmike78/scanner/pkg/apis/krino/v1alpha1"
	"github.com/radmike78/scanner/pkg/kubeclient"
)

const group = "krino.dev/v1alpha1"

type Controller struct {
	out       *handoff
	client    *kubeclient.Client
	namespace string
}

func NewController(ns string, cfg kubeclient.Config) (*Controller, error) {
	if len(validation.IsDNS1123Label(ns)) != 0 || cfg.Insecure || len(cfg.CAData) == 0 {
		return nil, errors.New("operator requires a namespace and verified cluster CA")
	}
	cfg.ResponseLimit = 4 << 20
	cfg.RejectRedirects = true
	c, err := kubeclient.New(cfg)
	if err != nil {
		return nil, err
	}
	return &Controller{client: c, namespace: ns}, nil
}

// Only project fields required for selection and counting. Never retain pod
// specs, environment variables, annotations or other workload credentials.
type container struct {
	Name    string
	ImageID string
	State   struct{ Running *struct{} }
}
type pod struct {
	Spec     podSpec
	Metadata struct {
		Namespace, UID    string
		Labels            map[string]string
		DeletionTimestamp *metav1.Time
	}
	Status struct {
		ContainerStatuses, InitContainerStatuses, EphemeralContainerStatuses []container
	}
}

var errList = errors.New("incomplete or oversized Kubernetes collection")

func list[T any](ctx context.Context, c *Controller, path, version, kind string, limit int) ([]T, error) {
	var all []T
	next, rv := "", ""
	remaining := 16 << 20
	for page := 0; page < 100; page++ {
		var p struct {
			APIVersion, Kind string
			Metadata         struct{ Continue, ResourceVersion string }
			Items            []T
		}
		endpoint := path + "?limit=50"
		if next != "" {
			endpoint += "&continue=" + url.QueryEscape(next)
		}
		var raw json.RawMessage
		if err := c.client.Get(ctx, endpoint, &raw); err != nil {
			return nil, err
		}
		remaining -= len(raw)
		if remaining < 0 || json.Unmarshal(raw, &p) != nil || p.Metadata.ResourceVersion == "" || page > 0 && p.Metadata.ResourceVersion != rv {
			return nil, errList
		}
		rv = p.Metadata.ResourceVersion
		if p.APIVersion != version || p.Kind != kind+"List" || p.Items == nil || len(all)+len(p.Items) > limit || len(p.Metadata.Continue) > 4096 {
			return nil, errList
		}
		all = append(all, p.Items...)
		if p.Metadata.Continue == "" {
			return all, nil
		}
		if p.Metadata.Continue == next || len(all) == limit {
			return nil, errList
		}
		next = p.Metadata.Continue
	}
	return nil, errList
}

func inventory(ctx context.Context, c *Controller) ([]pod, error) {
	pods, err := list[pod](ctx, c, "/api/v1/namespaces/"+c.namespace+"/pods", "v1", "Pod", 2500)
	if err != nil {
		return nil, err
	}
	seen := map[string]bool{}
	for _, p := range pods {
		m := p.Metadata
		if m.Namespace != c.namespace || m.UID == "" || seen[m.UID] {
			return nil, errList
		}
		seen[m.UID] = true
	}
	return pods, nil
}

func selectors(spec api.ScanSpec, ns string) ([]labels.Selector, error) {
	if len(spec.Targets) == 0 {
		return []labels.Selector{labels.Everything()}, nil
	}
	if len(spec.Targets) > 32 {
		return nil, errList
	}
	var out []labels.Selector
	for _, t := range spec.Targets {
		w := t.Workloads
		if w == nil || w.IncludeRunningFilesystem || t.Image != "" || t.Nodes != nil || t.VirtualMachines != nil ||
			len(w.Namespaces) > 1 || len(w.Namespaces) == 1 && w.Namespaces[0] != ns {
			return nil, errList
		}
		sel := labels.Everything()
		if w.Selector != nil {
			if len(w.Selector.MatchExpressions)+len(w.Selector.MatchLabels) > 32 {
				return nil, errList
			}
			var err error
			sel, err = metav1.LabelSelectorAsSelector(w.Selector)
			if err != nil {
				return nil, err
			}
		}
		out = append(out, sel)
	}
	return out, nil
}

type counts struct{ pods, running, images, unresolved int }

func count(ctx context.Context, pods []pod, sels []labels.Selector) (counts, error) {
	var n counts
	images := map[string]bool{}
	for _, p := range pods {
		if err := ctx.Err(); err != nil {
			return counts{}, err
		}
		if p.Metadata.DeletionTimestamp != nil {
			continue
		}
		for _, s := range sels {
			if !s.Matches(labels.Set(p.Metadata.Labels)) {
				continue
			}
			n.pods++
			for _, set := range [][]container{p.Status.ContainerStatuses, p.Status.InitContainerStatuses, p.Status.EphemeralContainerStatuses} {
				for _, ctr := range set {
					if ctr.State.Running == nil {
						continue
					}
					n.running++
					if ctr.ImageID == "" {
						n.unresolved++
					} else {
						images[ctr.ImageID] = true
					}
				}
			}
			break
		}
	}
	n.images = len(images)
	return n, nil
}

func set(conditions *[]metav1.Condition, generation int64, now time.Time, kind, state, reason, message string) {
	cond := Condition(kind, state, reason, message, now)
	cond.ObservedGeneration = generation
	meta.SetStatusCondition(conditions, cond)
}

func (c *Controller) patch(ctx context.Context, r string, m metav1.ObjectMeta, status any) error {
	if m.Namespace != c.namespace || m.Generation <= 0 {
		return errList
	}
	return c.client.PatchStatus(ctx, c.namespace, r, m.Name, string(m.UID), m.ResourceVersion, status)
}

func (c *Controller) scans(ctx context.Context, base string, now time.Time) error {
	scans, err := list[api.Scan](ctx, c, base+"scans", group, "Scan", 200)
	if err != nil {
		return err
	}
	var pods []pod
	var failed, loaded, published bool
	for _, s := range scans {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		old := s.Status
		if s.DeletionTimestamp != nil || (old.Phase != "" && old.Phase != "InventoryOnly") || old.CompletedAt != nil || old.BundleRef != nil {
			continue
		}
		if s.Namespace != c.namespace {
			failed = true
			continue
		}
		state, reason, message := "False", "UnsupportedTarget", "Use namespace-local pod selectors. Other targets require a separate worker."
		var n counts
		sels, selectionErr := selectors(s.Spec, c.namespace)
		if selectionErr == nil {
			var e error
			if !loaded {
				pods, err = inventory(ctx, c)
				loaded = true
			}
			if err != nil {
				failed = true
				reason, message = "InventoryUnavailable", "Pod inventory unavailable or over budget. Check API access and collection size."
			} else {
				n, e = count(ctx, pods, sels)
				if e != nil {
					return e
				}
				state, reason, message = "True", "Observed", fmt.Sprintf("%d selected pods, %d running containers without image IDs", n.pods, n.unresolved)
			}
		}
		cond := append([]metav1.Condition(nil), old.Conditions...)
		set(&cond, s.Generation, now, "InventoryReady", state, reason, message)
		if c.out != nil && c.out.scope.UID != "" && string(s.UID) == c.out.scope.UID {
			if state == "True" && s.Generation == c.out.scope.Generation && !published && c.out.write(ctx, pods, sels, now) == nil {
				published = true
				set(&cond, s.Generation, now, "InventoryExported", "True", "SignedInventory", "Inventory exported. Worker receipt and assessment remain unconfirmed.")
			} else {
				failed = true
				set(&cond, s.Generation, now, "InventoryExported", "False", "HandoffUnavailable", "Check scope, generation, inventory, policy expiry and output storage.")
			}
		} else {
			meta.RemoveStatusCondition(&cond, "InventoryExported")
		}
		set(&cond, s.Generation, now, "Ready", "False", "AssessmentPending", "Inventory only. Scanner findings and runtime coverage are unavailable.")
		const summary = "Inventory only (unassessed)"
		if old.Phase == "InventoryOnly" && old.Coverage.Summary == summary && int(old.Estate.Images) == n.images && int(old.Estate.RunningContainers) == n.running && reflect.DeepEqual(old.Conditions, cond) {
			continue
		}
		change := map[string]any{"phase": "InventoryOnly", "conditions": cond, "estate": map[string]int{"images": n.images, "runningContainers": n.running}, "coverage": map[string]string{"summary": summary}}
		if c.patch(ctx, "scans", s.ObjectMeta, change) != nil {
			failed = true
		}
	}
	if failed || c.out != nil && c.out.scope.UID != "" && !published {
		return errors.New("scan inventory reconciliation incomplete")
	}
	return nil
}

func (c *Controller) exceptions(ctx context.Context, base string, now time.Time) error {
	items, err := list[api.Exception](ctx, c, base+"exceptions", group, "Exception", 200)
	if err != nil {
		return err
	}
	failed := false
	for _, x := range items {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if x.DeletionTimestamp != nil {
			continue
		}
		state := ExceptionState(x.Spec, now)
		cond := append([]metav1.Condition(nil), x.Status.Conditions...)
		valid := "True"
		if state == "expired" {
			valid = "False"
		}
		set(&cond, x.Generation, now, "WithinLifetime", valid, "ExpiryEvaluated", "Expiry state: "+state+". This condition does not approve suppression.")
		if x.Status.State == state && reflect.DeepEqual(x.Status.Conditions, cond) {
			continue
		}
		if c.patch(ctx, "exceptions", x.ObjectMeta, map[string]any{"state": state, "conditions": cond}) != nil {
			failed = true
		}
	}
	if failed {
		return errors.New("exception reconciliation incomplete")
	}
	return nil
}

// Reconcile runs independent passes. Conflicts are retried from a fresh list on
// the next poll. API responses never enter operator logs.
func (c *Controller) Reconcile(ctx context.Context, now time.Time) error {
	base := "/apis/" + group + "/namespaces/" + c.namespace + "/"
	var failures []error
	for _, pass := range []struct {
		name string
		run  func(context.Context, string, time.Time) error
	}{{"exceptions", c.exceptions}, {"schedules", c.schedules}, {"scans", c.scans}} {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		child, cancel := context.WithTimeout(ctx, 45*time.Second)
		err := pass.run(child, base, now)
		cancel()
		if err != nil {
			failures = append(failures, errors.New(pass.name+" reconciliation incomplete"))
		}
	}
	return errors.Join(failures...)
}
