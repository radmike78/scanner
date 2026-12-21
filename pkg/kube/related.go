package kube

import (
	"context"
	"encoding/json/v2"
	"io"
	"net/http"
	"regexp"
	"time"

	"k8s.io/apimachinery/pkg/util/validation"
)

// ResourcePin identifies an approved object revision. The canary only accepts
// namespaced pins. Kubernetes resourceVersion values are opaque strings.
type ResourcePin struct {
	Kind    string `json:"kind"`
	Name    string `json:"name"`
	UID     string `json:"uid"`
	Version string `json:"resource_version"`
}

type pinEndpoint struct{ prefix, version, plural string }

var pinEndpoints = map[string]pinEndpoint{
	"Role":           {"/apis/", "rbac.authorization.k8s.io/v1", "roles"},
	"RoleBinding":    {"/apis/", "rbac.authorization.k8s.io/v1", "rolebindings"},
	"NetworkPolicy":  {"/apis/", "networking.k8s.io/v1", "networkpolicies"},
	"ServiceAccount": {"/api/", "v1", "serviceaccounts"},
}

var resourceVersion = regexp.MustCompile(`^[!-~]{1,128}$`)

func validRelated(pins []ResourcePin) bool {
	if len(pins) > 8 {
		return false
	}
	seen := map[string]bool{}
	for _, p := range pins {
		k := p.Kind + "/" + p.Name
		if _, ok := pinEndpoints[p.Kind]; !ok || len(validation.IsDNS1123Subdomain(p.Name)) != 0 || !uidFormat.MatchString(p.UID) || !resourceVersion.MatchString(p.Version) || seen[k] || seen[p.UID] {
			return false
		}
		seen[k], seen[p.UID] = true, true
	}
	return true
}

// Reads use the existing loopback client, TLS pin, fixed namespace and
// authority. No browser input supplies paths or changes the selected objects.
func (c *rolloutClient) related(ctx context.Context) bool {
	for _, p := range c.a.Related {
		if !c.relatedObject(ctx, p) {
			return false
		}
	}
	return true
}

func (c *rolloutClient) relatedObject(ctx context.Context, p ResourcePin) bool {
	endpoint := pinEndpoints[p.Kind]
	url := c.a.Server + endpoint.prefix + endpoint.version + "/namespaces/" + c.a.namespace() + "/" + endpoint.plural + "/" + p.Name
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil || !time.Now().Before(c.until) {
		return false
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	req.Header.Set("Accept", "application/json")
	res, err := c.http.Do(req)
	if err != nil {
		return false
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return false
	}
	raw, err := io.ReadAll(io.LimitReader(res.Body, (256<<10)+1))
	var doc struct {
		Kind    string `json:"kind"`
		Version string `json:"apiVersion"`
		Meta    struct {
			Name      string `json:"name"`
			Namespace string `json:"namespace"`
			UID       string `json:"uid"`
			Version   string `json:"resourceVersion"`
			Deleted   string `json:"deletionTimestamp"`
		} `json:"metadata"`
	}
	return err == nil && len(raw) <= 256<<10 && json.Unmarshal(raw, &doc) == nil && doc.Kind == p.Kind && doc.Version == endpoint.version &&
		doc.Meta.Name == p.Name && doc.Meta.Namespace == c.a.namespace() && doc.Meta.UID == p.UID && doc.Meta.Version == p.Version && doc.Meta.Deleted == ""
}
