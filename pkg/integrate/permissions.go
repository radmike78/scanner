package integrate

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"

	"github.com/radmike78/scanner/pkg/kubeclient"
)

// Need is one Kubernetes permission and why Krino wants it.
type Need struct {
	Verb     string `json:"verb"`
	Group    string `json:"group"`
	Resource string `json:"resource"`
	// Level is required (a scan cannot work without it), optional (it adds
	// a section of the plan) or excess (a read-only scanner must not have
	// it; reported, never used).
	Level string `json:"level"`
	Why   string `json:"why"`
}

const (
	Required = "required"
	Optional = "optional"
	Excess   = "excess"
)

// ScanNeeds is what a cluster scan uses. All of it is read-only, all of it
// cluster-wide, and none of it is Secrets.
var ScanNeeds = []Need{
	{"list", "", "pods", Required, "find every running image and the digest it runs"},
	{"list", "", "namespaces", Required, "scan every namespace, including ones created later"},
	{"list", "", "services", Required, "work out which workloads are reachable"},
	{"list", "", "serviceaccounts", Required, "see whether each pod's token is mounted"},
	{"list", "apps", "deployments", Required, "attach findings to the workloads people own"},
	{"list", "apps", "statefulsets", Required, "attach findings to the workloads people own"},
	{"list", "apps", "daemonsets", Required, "attach findings to the workloads people own"},
	{"list", "apps", "replicasets", Required, "trace pods back to their workloads"},
	{"list", "batch", "jobs", Optional, "include batch workloads"},
	{"list", "batch", "cronjobs", Optional, "include scheduled workloads"},
	{"list", "networking.k8s.io", "ingresses", Required, "work out which workloads are reachable from outside"},
	{"list", "route.openshift.io", "routes", Required, "work out which workloads are reachable from outside (OpenShift)"},
	{"list", "gateway.networking.k8s.io", "httproutes", Optional, "work out exposure through the Gateway API"},
	{"get", "config.openshift.io", "clusterversions", Optional, "read the OpenShift release, to check the platform's own images and support status"},
	{"list", "rbac.authorization.k8s.io", "roles", Optional, "say what an exploited workload's service account could do next"},
	{"list", "rbac.authorization.k8s.io", "rolebindings", Optional, "say what an exploited workload's service account could do next"},
	{"list", "rbac.authorization.k8s.io", "clusterroles", Optional, "say what an exploited workload's service account could do next"},
	{"list", "rbac.authorization.k8s.io", "clusterrolebindings", Optional, "say what an exploited workload's service account could do next"},
}

// ExcessNeeds are permissions a scanner should not hold. Having one does
// not stop a scan; it is reported, because a scanner credential that can
// read every Secret is a target worth more than the scanner.
var ExcessNeeds = []Need{
	{"list", "", "secrets", Excess, "reads every Secret in the cluster"},
	{"get", "", "secrets", Excess, "reads Secrets by name"},
	{"create", "", "pods", Excess, "starts workloads"},
	{"create", "", "pods/exec", Excess, "runs commands inside other pods"},
	{"patch", "apps", "deployments", Excess, "changes workloads"},
	{"delete", "", "namespaces", Excess, "deletes namespaces"},
	{"create", "rbac.authorization.k8s.io", "clusterrolebindings", Excess, "grants itself or anyone more permissions"},
	{"escalate", "rbac.authorization.k8s.io", "clusterroles", Excess, "raises role permissions beyond its own"},
	{"create", "", "serviceaccounts/token", Excess, "mints tokens for other ServiceAccounts"},
	{"get", "", "nodes/proxy", Excess, "reaches the kubelet API (exec into any pod on the node)"},
	{"bind", "rbac.authorization.k8s.io", "clusterroles", Excess, "binds roles it does not hold"},
	{"impersonate", "", "users", Excess, "acts as other users"},
	{"impersonate", "", "serviceaccounts", Excess, "acts as other ServiceAccounts"},
	{"*", "*", "*", Excess, "has wildcard (cluster-admin-like) access"},
}

// Check is the outcome of one permission question.
type Check struct {
	Need
	Allowed bool   `json:"allowed"`
	Skipped string `json:"skipped,omitempty"` // why it was not asked (API not served)
	Error   string `json:"error,omitempty"`
}

// Report is the outcome of checking an identity against a cluster.
type Report struct {
	Server     string   `json:"server"`
	Identity   string   `json:"identity"`
	Username   string   `json:"username,omitempty"`
	Groups     []string `json:"groups,omitempty"`
	Version    string   `json:"version,omitempty"`
	Platform   string   `json:"platform,omitempty"` // openshift, when detected
	Unverified bool     `json:"unverified,omitempty"`
	Checks     []Check  `json:"checks"`
}

// Missing returns the checks at a level that were asked and refused.
func (r Report) Missing(level string) []Check {
	var out []Check
	for _, c := range r.Checks {
		if c.Level == level && c.Skipped == "" && !c.Allowed {
			out = append(out, c)
		}
	}
	return out
}

// Excessive returns the permissions the identity holds but should not.
func (r Report) Excessive() []Check {
	var out []Check
	for _, c := range r.Checks {
		if c.Level == Excess && c.Allowed {
			out = append(out, c)
		}
	}
	return out
}

// Ready reports whether a scan can run: connected, and every required
// permission held.
func (r Report) Ready() bool { return len(r.Missing(Required)) == 0 }

// CheckCluster connects and asks the API server, one SelfSubjectAccessReview
// at a time, whether this identity holds each permission a scan needs, and
// whether it holds any it should not. Checks for APIs the cluster does not
// serve (OpenShift routes on a non-OpenShift cluster) are skipped, not failed.
func CheckCluster(ctx context.Context, c *kubeclient.Client) (Report, error) {
	r := Report{Server: c.Server(), Identity: c.Identity(), Unverified: c.Unverified()}
	v, err := c.ServerVersion(ctx)
	switch {
	case err == nil:
		r.Version = v.GitVersion
	case kubeclient.IsUnauthorized(err):
		return r, fmt.Errorf("the API server rejected the credential (401): it is wrong, expired or revoked")
	case kubeclient.IsForbidden(err):
		// Authenticated but refused /version: some clusters remove public
		// discovery access. The credential works; carry on.
		r.Version = "unknown (version endpoint refused)"
	case errors.As(err, new(*kubeclient.CredentialError)):
		return r, fmt.Errorf("no credential to present, so the API server was not asked: %w", err)
	default:
		return r, fmt.Errorf("cannot reach the API server: %w", err)
	}
	if user, groups, err := c.WhoAmI(ctx); err == nil {
		r.Username, r.Groups = user, groups
	}
	groups, err := c.Groups(ctx)
	if err != nil {
		return r, fmt.Errorf("listing API groups: %w", err)
	}
	if groups["config.openshift.io"] {
		r.Platform = "openshift"
	}
	for _, n := range append(append([]Need{}, ScanNeeds...), ExcessNeeds...) {
		ch := Check{Need: n}
		if n.Group != "*" && !groups[n.Group] {
			ch.Skipped = "this cluster does not serve the " + n.Group + " API"
			r.Checks = append(r.Checks, ch)
			continue
		}
		ok, _, err := c.CanI(ctx, kubeclient.Access{Verb: n.Verb, Group: n.Group, Resource: n.Resource})
		if err != nil {
			ch.Error = err.Error()
		}
		ch.Allowed = ok
		r.Checks = append(r.Checks, ch)
	}
	return r, nil
}

// Summary is the report in a few lines.
func (r Report) Summary() []string {
	var out []string
	who := r.Identity
	if r.Username != "" {
		who = r.Username
	}
	out = append(out, fmt.Sprintf("connected to %s (Kubernetes %s) as %s", r.Server, r.Version, who))
	if r.Unverified {
		out = append(out, "WARNING: the server's certificate was not verified; results from this connection are unverified")
	}
	if m := r.Missing(Required); len(m) > 0 {
		out = append(out, fmt.Sprintf("NOT READY: %d required permission(s) missing: %s", len(m), needList(m)))
	} else {
		out = append(out, "ready to scan: every required permission is held")
	}
	if m := r.Missing(Optional); len(m) > 0 {
		out = append(out, fmt.Sprintf("optional, missing: %s", needList(m)))
	}
	if x := r.Excessive(); len(x) > 0 {
		var why []string
		for _, c := range x {
			why = append(why, c.Why)
		}
		sort.Strings(why)
		out = append(out, fmt.Sprintf("OVER-PRIVILEGED: this identity %s. A scanner needs none of this; bind it to krino-reader only (krino integrate grant)", strings.Join(dedupe(why), "; ")))
	}
	return out
}

func needList(cs []Check) string {
	var s []string
	for _, c := range cs {
		s = append(s, c.Label())
	}
	return strings.Join(s, ", ")
}

// Label is how a permission is shown: "list pods (core)".
func (n Need) Label() string {
	if n.Verb == "*" && n.Group == "*" && n.Resource == "*" {
		return "anything on anything (*/*/*)"
	}
	g := n.Group
	if g == "" {
		g = "core"
	}
	return n.Verb + " " + n.Resource + " (" + g + ")"
}

func dedupe(in []string) []string {
	var out []string
	for i, s := range in {
		if i == 0 || in[i-1] != s {
			out = append(out, s)
		}
	}
	return out
}
