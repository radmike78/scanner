package kube

import (
	"context"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"strings"

	"github.com/radmike78/scanner/pkg/kubeclient"
	"k8s.io/apimachinery/pkg/util/validation"
)

// PolicyObservation compares one operator-selected resource to the installed
// baseline. Object revisions are opaque. A match says nothing about effective
// access, other bindings, admission or the enforcement of a NetworkPolicy.
type PolicyObservation struct {
	Expected ResourcePin `json:"expected"`
	State    string      `json:"state"`
	UID      string      `json:"uid,omitzero"`
	Version  string      `json:"resource_version,omitzero"`
}

// Keep cluster-scoped reads separate from the namespaced canary allowlist.
// Never follow a roleRef or selector supplied by a resource.
func observationEndpoint(kind string) (pinEndpoint, bool) {
	switch kind {
	case "ClusterRole", "ClusterRoleBinding":
		return pinEndpoint{"/apis/", "rbac.authorization.k8s.io/v1", strings.ToLower(kind) + "s"}, true
	case "Role", "RoleBinding", "NetworkPolicy", "ServiceAccount":
		return pinEndpoints[kind], false
	default:
		return pinEndpoint{}, false
	}
}

func policyFingerprint(pins []ResourcePin) (string, int, error) {
	if len(pins) == 0 {
		return "", 0, nil
	}
	if len(pins) > 8 {
		return "", 0, errReader
	}
	cluster := 0
	seen := map[string]bool{}
	for _, p := range pins {
		endpoint, global := observationEndpoint(p.Kind)
		k := p.Kind + "/" + p.Name
		if endpoint.plural == "" || !uidFormat.MatchString(p.UID) || !resourceVersion.MatchString(p.Version) || seen[p.UID] || seen[k] {
			return "", 0, errReader
		}
		// Permit common system: RBAC names without accepting arbitrary URL segments.
		name := p.Name
		if endpoint.version == "rbac.authorization.k8s.io/v1" {
			name = strings.ReplaceAll(name, ":", ".")
		}
		if len(validation.IsDNS1123Subdomain(name)) != 0 {
			return "", 0, errReader
		}
		if global {
			cluster++
		}
		seen[p.UID], seen[k] = true, true
	}
	raw, err := json.Marshal(pins, json.Deterministic(true))
	if err != nil {
		return "", 0, errReader
	}
	return checksum(raw), cluster, nil
}

func (p PolicyObservation) comparison() string {
	switch {
	case p.UID != p.Expected.UID:
		return "replaced"
	case p.Version != p.Expected.Version:
		return "changed"
	default:
		return "matched"
	}
}

func (s ReaderSnapshot) validPolicy() bool {
	if len(s.Policy) != s.Scope.PolicyCount || len(s.Policy) > 8 || len(s.Policy) > 0 && (s.Scope.SystemUID == "" || s.Scope.NamespaceUID == "") {
		return false
	}
	var pins []ResourcePin
	for _, p := range s.Policy {
		pins = append(pins, p.Expected)
		switch p.State {
		case "forbidden", "not_found":
			if p.UID != "" || p.Version != "" {
				return false
			}
		default:
			if !uidFormat.MatchString(p.UID) || !resourceVersion.MatchString(p.Version) || p.State != "deleting" && p.State != p.comparison() {
				return false
			}
		}
	}
	hash, cluster, err := policyFingerprint(pins)
	return err == nil && hash == s.Scope.PolicySHA256 && cluster == s.Scope.ClusterPins
}

func (r RuntimeReader) readPolicy(ctx context.Context, c *kubeclient.Client, budget int) ([]PolicyObservation, error) {
	var out []PolicyObservation
	for _, pin := range r.PolicyPins {
		endpoint, global := observationEndpoint(pin.Kind)
		ns := r.Namespace
		path := endpoint.prefix + endpoint.version
		if global {
			ns = ""
		} else {
			path += "/namespaces/" + ns
		}
		path += "/" + endpoint.plural + "/" + pin.Name
		o := PolicyObservation{Expected: pin}
		var raw jsontext.Value
		err := c.Get(ctx, path, &raw)
		switch {
		case kubeclient.IsForbidden(err):
			o.State = "forbidden"
		case kubeclient.IsNotFound(err):
			o.State = "not_found"
		case err != nil:
			return nil, errReader
		default:
			budget -= len(raw)
			var obj struct {
				Kind    string `json:"kind"`
				Version string `json:"apiVersion"`
				Meta    struct {
					Name     string `json:"name"`
					NS       string `json:"namespace"`
					UID      string `json:"uid"`
					Version  string `json:"resourceVersion"`
					Deleting string `json:"deletionTimestamp"`
				} `json:"metadata"`
			}
			if budget < 0 || len(raw) > 256<<10 || json.Unmarshal(raw, &obj) != nil ||
				obj.Kind != pin.Kind || obj.Version != endpoint.version || obj.Meta.NS != ns || obj.Meta.Name != pin.Name ||
				!uidFormat.MatchString(obj.Meta.UID) || !resourceVersion.MatchString(obj.Meta.Version) {
				return nil, errReader
			}
			o.UID, o.Version = obj.Meta.UID, obj.Meta.Version
			o.State = o.comparison()
			if obj.Meta.Deleting != "" {
				o.State = "deleting"
			}
		}
		out = append(out, o)
	}
	return out, nil
}

func (s ReaderSnapshot) policyCounts() (drift, unknown int) {
	for _, p := range s.Policy {
		switch p.State {
		case "changed", "replaced", "deleting":
			drift++
		case "matched":
		default:
			unknown++
		}
	}
	return
}
