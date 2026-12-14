package kubeclient

import (
	"context"
	"errors"
	"net/http"

	"k8s.io/apimachinery/pkg/util/validation"
)

// PatchStatus permits only the operator's namespaced status resources.
// The API server checks resourceVersion before accepting the merge patch.
func (c *Client) PatchStatus(ctx context.Context, namespace, resource, name, uid, version string, status any) error {
	if c.Unverified() || !c.cfg.RejectRedirects || uid == "" || version == "" ||
		len(validation.IsDNS1123Label(namespace)) > 0 || len(validation.IsDNS1123Subdomain(name)) > 0 ||
		(resource != "scans" && resource != "exceptions" && resource != "scanschedules") {
		return errors.New("invalid status update or unsafe client")
	}
	path := "/apis/krino.dev/v1alpha1/namespaces/" + namespace + "/" + resource + "/" + name + "/status"
	return c.do(ctx, http.MethodPatch, path, map[string]any{
		"metadata": map[string]string{"uid": uid, "resourceVersion": version},
		"status":   status,
	}, nil)
}
