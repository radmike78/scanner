package integrate

import (
	"context"
	"fmt"
	"net/url"
	"regexp"
	"strings"

	"github.com/radmike78/scanner/internal/fileguard"
	"github.com/radmike78/scanner/pkg/kubeclient"
)

// rancherClient reaches a downstream cluster through Rancher's Kubernetes
// API proxy, https://RANCHER/k8s/clusters/ID, with a Rancher API token.
// Rancher authenticates the token and impersonates the token's user on the
// downstream cluster, so the user's Rancher roles decide what the scan can
// see — which is why the grant is a Rancher role, not a cluster binding.
func rancherClient(ctx context.Context, in Integration) (*kubeclient.Client, Notes, error) {
	token, err := in.Secret("token")
	if err != nil {
		return nil, nil, err
	}
	var ca []byte
	if p := in.Setting("ca_file"); p != "" {
		if ca, err = fileguard.Read(p, 4<<20, false); err != nil {
			return nil, nil, err
		}
	}
	base := strings.TrimSuffix(in.Endpoint, "/")
	// A cluster ID goes straight to the proxy. Only a display name needs the
	// /v3 lookup, and a cluster-scoped API key (the recommended kind) cannot
	// call /v3 at all.
	id, state := in.Setting("cluster"), ""
	if !rancherID.MatchString(id) {
		if id, state, err = rancherClusterID(ctx, base, token, ca, id); err != nil {
			return nil, nil, err
		}
	}
	var notes Notes
	if state != "" && state != "active" {
		notes = append(notes, "Rancher reports the cluster as "+state)
	}
	c, err := kubeclient.New(kubeclient.Config{
		Server: base + "/k8s/clusters/" + url.PathEscape(id), CAData: ca, Token: token,
		Describe: "Rancher API token " + strings.SplitN(token, ":", 2)[0] + " on cluster " + id,
	})
	return c, notes, err
}

// rancherID matches Rancher cluster IDs: c-xxxxx (imported or legacy),
// c-m-xxxxxxxx (provisioned RKE2/K3s) and local.
var rancherID = regexp.MustCompile(`^(c-[a-z0-9]{5,}|c-m-[a-z0-9]{8,}|local)$`)

// rancherClusterID resolves a cluster name to its ID; an ID is returned as
// is after confirming it exists and the token can see it.
func rancherClusterID(ctx context.Context, base, token string, ca []byte, want string) (string, string, error) {
	c, err := kubeclient.New(kubeclient.Config{Server: base, CAData: ca, Token: token})
	if err != nil {
		return "", "", err
	}
	var list struct {
		Data []struct {
			ID    string `json:"id"`
			Name  string `json:"name"`
			State string `json:"state"`
		} `json:"data"`
	}
	if err := c.Get(ctx, "/v3/clusters", &list); err != nil {
		if kubeclient.IsUnauthorized(err) {
			return "", "", fmt.Errorf("Rancher rejected the API token (expired, revoked or wrong): %w", err)
		}
		return "", "", fmt.Errorf("listing Rancher clusters to resolve %q (a cluster-scoped API key cannot; set cluster to the ID, c-m-…, shown in the cluster's URL): %w", want, err)
	}
	var names []string
	for _, d := range list.Data {
		if d.ID == want || d.Name == want {
			return d.ID, d.State, nil
		}
		names = append(names, d.Name+" ("+d.ID+")")
	}
	return "", "", fmt.Errorf("this token sees no Rancher cluster %q; it sees: %s", want, strings.Join(names, ", "))
}
