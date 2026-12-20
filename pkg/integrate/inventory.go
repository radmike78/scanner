package integrate

import (
	"context"
	"encoding/json"
	"errors"

	"github.com/radmike78/scanner/pkg/kube"
	"github.com/radmike78/scanner/pkg/kubeclient"
	"k8s.io/apimachinery/pkg/util/validation"
)

// Do not retain last-applied configurations, literal environment values,
// arguments, or arbitrary status fields in newly collected resources.
func reduceObject(path string, raw json.RawMessage) (json.RawMessage, error) {
	var kind, version string
	switch path {
	case "/api/v1/namespaces":
		kind, version = "Namespace", "v1"
	case "/apis/batch/v1/jobs":
		kind, version = "Job", "batch/v1"
	case "/apis/apps/v1/replicasets":
		kind, version = "ReplicaSet", "apps/v1"
	case policyPath:
		kind, version = "NetworkPolicy", "networking.k8s.io/v1"
	default:
		return raw, nil
	}
	bad := errors.New("invalid inventory object")
	var doc struct {
		Version string `json:"apiVersion"`
		Kind    string `json:"kind"`
		Meta    struct {
			Name   string            `json:"name"`
			NS     string            `json:"namespace"`
			Labels map[string]string `json:"labels"`
		} `json:"metadata"`
		Spec json.RawMessage `json:"spec"`
	}
	if json.Unmarshal(raw, &doc) != nil || doc.Kind != kind || doc.Version != version || len(validation.IsDNS1123Subdomain(doc.Meta.Name)) != 0 {
		return nil, bad
	}
	meta := map[string]any{"name": doc.Meta.Name}
	out := map[string]any{"apiVersion": version, "kind": kind, "metadata": meta}
	if kind == "Namespace" {
		if doc.Meta.NS != "" || len(validation.IsDNS1123Label(doc.Meta.Name)) != 0 {
			return nil, bad
		}
		return json.Marshal(out)
	}
	if len(validation.IsDNS1123Label(doc.Meta.NS)) != 0 {
		return nil, bad
	}
	meta["namespace"] = doc.Meta.NS
	if kind == "NetworkPolicy" {
		out["spec"] = doc.Spec
	} else {
		var controller struct {
			Template struct {
				Metadata struct {
					Labels map[string]string `json:"labels"`
				} `json:"metadata"`
				Spec kube.PodSpec `json:"spec"`
			} `json:"template"`
		}
		if json.Unmarshal(doc.Spec, &controller) != nil || len(controller.Template.Spec.Containers) == 0 {
			return nil, bad
		}
		meta["labels"] = doc.Meta.Labels
		out["spec"] = controller
	}
	return json.Marshal(out)
}

const policyPath = "/apis/networking.k8s.io/v1/networkpolicies"

// Stage the entire list before allowing a partial response to affect findings.
func collectPolicies(ctx context.Context, c *kubeclient.Client, inv *Inventory) bool {
	items, err := c.List(ctx, policyPath)
	if err != nil || len(items) > 4096 {
		return false
	}
	staged := *inv.Objects // policy collection starts with no policy slice
	for i, it := range items {
		items[i], err = reduceObject(policyPath, it)
		if err != nil || staged.AddObject(items[i]) != nil {
			return false
		}
	}
	inv.Objects = &staged
	inv.Raw = append(inv.Raw, items...)
	return true
}
