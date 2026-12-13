// Package deploy holds Krino's Kubernetes manifests. This test enforces the
// rule they are written to: the default install grants no escalated
// privilege. Anything stronger lives in deploy/grants/ and is applied by an
// administrator on purpose, never by Krino and never by default.
package deploy

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"sigs.k8s.io/yaml"
)

type object = map[string]any

func load(t *testing.T, path string) []object {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var out []object
	for _, doc := range strings.Split(string(raw), "\n---") {
		if strings.TrimSpace(doc) == "" {
			continue
		}
		var o object
		if err := yaml.Unmarshal([]byte(doc), &o); err != nil {
			t.Fatalf("%s: %v", path, err)
		}
		if o != nil {
			out = append(out, o)
		}
	}
	return out
}

// baseObjects is everything `kubectl apply -k deploy/` would create.
func baseObjects(t *testing.T) []object {
	t.Helper()
	k := load(t, "kustomization.yaml")[0]
	var out []object
	for _, r := range k["resources"].([]any) {
		res := r.(string)
		if strings.HasPrefix(res, "grants") {
			t.Fatalf("the base install includes %s: grants are applied by an administrator, never by default", res)
		}
		out = append(out, load(t, filepath.FromSlash(res))...)
	}
	return out
}

func strs(v any) []string {
	var out []string
	for _, x := range asSlice(v) {
		out = append(out, x.(string))
	}
	return out
}

func asSlice(v any) []any {
	s, _ := v.([]any)
	return s
}

func has(list []string, want ...string) bool {
	for _, x := range list {
		for _, w := range want {
			if x == w {
				return true
			}
		}
	}
	return false
}

func name(o object) string { return o["kind"].(string) + "/" + o["metadata"].(object)["name"].(string) }

func TestTheBaseInstallCannotWriteOutsideItsOwnResources(t *testing.T) {
	for _, o := range baseObjects(t) {
		if o["kind"] != "ClusterRole" {
			continue
		}
		for _, r := range asSlice(o["rules"]) {
			rule := r.(object)
			groups, resources, verbs := strs(rule["apiGroups"]), strs(rule["resources"]), strs(rule["verbs"])
			if has(verbs, "*") || has(resources, "*") || has(groups, "*") {
				t.Errorf("%s: wildcard rule %v", name(o), rule)
			}
			if has(resources, "secrets") {
				t.Errorf("%s: cluster-wide secret access; that is a grant in deploy/grants/pull-secrets", name(o))
			}
			if has(groups, "rbac.authorization.k8s.io", "security.openshift.io") {
				t.Errorf("%s: can read or change RBAC or SCCs, which would let Krino widen its own access", name(o))
			}
			if has(verbs, "escalate", "bind", "impersonate") {
				t.Errorf("%s: holds %v", name(o), verbs)
			}
			writes := has(verbs, "create", "update", "patch", "delete", "deletecollection")
			ownOnly := len(groups) == 1 && groups[0] == "krino.dev"
			if writes && !ownOnly {
				t.Errorf("%s: cluster-wide write on %v %v — creating Jobs or pods anywhere is a route to any ServiceAccount", name(o), groups, resources)
			}
		}
	}
}

func TestNothingInTheBaseInstallRunsPrivileged(t *testing.T) {
	for _, o := range baseObjects(t) {
		switch o["kind"] {
		case "Namespace":
			labels := o["metadata"].(object)["labels"].(object)
			if labels["pod-security.kubernetes.io/enforce"] != "restricted" {
				t.Errorf("%s does not enforce the restricted Pod Security level", name(o))
			}
		case "Deployment", "DaemonSet", "StatefulSet", "Job":
			pod := o["spec"].(object)["template"].(object)["spec"].(object)
			for _, f := range []string{"hostPID", "hostNetwork", "hostIPC"} {
				if pod[f] == true {
					t.Errorf("%s uses %s", name(o), f)
				}
			}
			for _, v := range asSlice(pod["volumes"]) {
				if _, ok := v.(object)["hostPath"]; ok {
					t.Errorf("%s mounts a hostPath", name(o))
				}
			}
			for _, c := range asSlice(pod["containers"]) {
				sc, _ := c.(object)["securityContext"].(object)
				if sc == nil {
					t.Errorf("%s: container has no securityContext", name(o))
					continue
				}
				if sc["privileged"] == true || sc["allowPrivilegeEscalation"] != false {
					t.Errorf("%s: container may escalate privileges", name(o))
				}
				caps, _ := sc["capabilities"].(object)
				if len(asSlice(caps["add"])) > 0 || !has(strs(caps["drop"]), "ALL") {
					t.Errorf("%s: container must drop ALL capabilities and add none", name(o))
				}
			}
		}
	}
}

// The grants are where privilege lives, and none of them may be bound to the
// operator by the operator. Each must say how to revoke it.
func TestEveryGrantIsSelfDescribingAndRevocable(t *testing.T) {
	dirs, err := os.ReadDir("grants")
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range dirs {
		if !d.IsDir() {
			continue
		}
		files, _ := filepath.Glob(filepath.Join("grants", d.Name(), "*.yaml"))
		var text strings.Builder
		for _, f := range files {
			raw, _ := os.ReadFile(f)
			text.Write(raw)
		}
		if !strings.Contains(text.String(), "GRANT") {
			t.Errorf("grants/%s does not say, in the manifest itself, that it is a grant", d.Name())
		}
		if !strings.Contains(strings.ToLower(text.String()), "revoke") && !strings.Contains(text.String(), "oc apply") {
			t.Errorf("grants/%s does not say how to revoke it", d.Name())
		}
	}
}

func TestNoManifestPullsAnImageFromANamespaceThisProjectDoesNotOwn(t *testing.T) {
	err := filepath.WalkDir(".", func(p string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(p, ".yaml") {
			return err
		}
		raw, _ := os.ReadFile(p)
		for _, line := range strings.Split(string(raw), "\n") {
			l := strings.TrimSpace(line)
			if strings.HasPrefix(l, "newName:") && !strings.Contains(l, "ghcr.io/radmike78/") {
				t.Errorf("%s: %s", p, l)
			}
			if strings.HasPrefix(l, "image:") && strings.Contains(l, "/") && !strings.Contains(l, "ghcr.io/radmike78/") {
				t.Errorf("%s: %s — images are set through kustomize images blocks", p, l)
			}
			if strings.Contains(l, ":latest") || strings.TrimSpace(strings.TrimPrefix(l, "newTag:")) == "latest" {
				t.Errorf("%s: %s — a moving tag", p, l)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

// The admission webhook is applied separately, holds no Kubernetes
// permission at all, runs restricted, and cannot lock the cluster out.
func TestAdmissionInstallGrantsNothing(t *testing.T) {
	k := load(t, "admission/kustomization.yaml")[0]
	var objs []object
	for _, r := range k["resources"].([]any) {
		objs = append(objs, load(t, filepath.Join("admission", r.(string)))...)
	}
	for _, o := range objs {
		switch o["kind"] {
		case "Role", "ClusterRole", "RoleBinding", "ClusterRoleBinding":
			t.Errorf("the admission install creates a %s: the webhook needs no Kubernetes permission", o["kind"])
		case "ServiceAccount":
			if o["automountServiceAccountToken"] != false {
				t.Error("the webhook's ServiceAccount token must not be mounted")
			}
		case "Deployment":
			spec := o["spec"].(object)["template"].(object)["spec"].(object)
			if spec["automountServiceAccountToken"] != false {
				t.Error("the webhook pod mounts a ServiceAccount token")
			}
			for _, c := range asSlice(spec["containers"]) {
				sc := c.(object)["securityContext"].(object)
				if sc["allowPrivilegeEscalation"] != false || sc["readOnlyRootFilesystem"] != true {
					t.Errorf("container %v is not restricted", c.(object)["name"])
				}
			}
		case "ValidatingWebhookConfiguration":
			for _, w := range asSlice(o["webhooks"]) {
				w := w.(object)
				if w["failurePolicy"] != "Ignore" {
					t.Error("the default failure policy must not block the cluster when the webhook is down")
				}
				excluded := map[string]bool{}
				for _, e := range asSlice(w["namespaceSelector"].(object)["matchExpressions"]) {
					for _, v := range strs(e.(object)["values"]) {
						excluded[v] = true
					}
				}
				if !excluded["kube-system"] || !excluded["krino-system"] {
					t.Error("kube-system and krino-system must never be sent to the webhook")
				}
			}
		}
	}
}

func TestOperatorIsNamespaceStatusOnly(t *testing.T) {
	seen := map[string]bool{}
	for _, o := range baseObjects(t) {
		switch o["kind"] {
		case "ClusterRole", "ClusterRoleBinding":
			t.Fatal("inventory must be namespace bound")
		case "Role":
			if o["metadata"].(object)["namespace"] != "krino-system" {
				t.Fatal("unexpected namespace")
			}
			for _, r := range o["rules"].([]any) {
				rule := r.(object)
				for _, resource := range strs(rule["resources"]) {
					want, group := "list", "krino.dev"
					switch resource {
					case "pods":
						group = ""
					case "scans", "exceptions":
					case "scans/status", "exceptions/status":
						want = "patch"
					default:
						t.Fatal(resource)
					}
					if v, g := strs(rule["verbs"]), strs(rule["apiGroups"]); len(v) != 1 || v[0] != want || len(g) != 1 || g[0] != group {
						t.Fatal(rule)
					}
					seen[resource] = true
				}
			}
		}
	}
	if len(seen) != 5 {
		t.Fatal(seen)
	}
}
