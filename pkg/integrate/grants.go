package integrate

import (
	"fmt"
	"sort"
	"strings"
)

// ReaderRole is the ClusterRole every platform's grant binds. It is built
// from ScanNeeds, so the permissions Krino asks for and the permissions it
// checks for cannot drift apart.
const ReaderRole = "krino-reader"

// ReaderNamespace holds the ServiceAccount for token-based platforms.
const ReaderNamespace = "krino-system"

// ReaderClusterRole renders the krino-reader ClusterRole. includeRBAC adds
// read access to RBAC objects, which the plan uses to say what an exploited
// workload could do next; it is a separate decision because it reveals who
// can do what in the cluster.
func ReaderClusterRole(includeRBAC bool) string {
	byGroup := map[string]map[string]map[string]bool{} // group -> resource -> verbs
	for _, n := range ScanNeeds {
		if n.Group == "rbac.authorization.k8s.io" && !includeRBAC {
			continue
		}
		if byGroup[n.Group] == nil {
			byGroup[n.Group] = map[string]map[string]bool{}
		}
		if byGroup[n.Group][n.Resource] == nil {
			byGroup[n.Group][n.Resource] = map[string]bool{}
		}
		// list implies get and watch for a reader; the check asks for list.
		if n.Verb == "list" {
			byGroup[n.Group][n.Resource]["get"] = true
			byGroup[n.Group][n.Resource]["watch"] = true
		}
		byGroup[n.Group][n.Resource][n.Verb] = true
	}
	var groups []string
	for g := range byGroup {
		groups = append(groups, g)
	}
	sort.Strings(groups)

	var b strings.Builder
	b.WriteString(`# krino-reader: what a Krino scan needs, and nothing more. Read-only,
# cluster-wide, and no Secrets: a scanner credential that can read every
# Secret is worth more to an attacker than the scanner is to you.
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: krino-reader
  labels:
    app.kubernetes.io/name: krino
rules:
`)
	for _, g := range groups {
		var res []string
		verbs := map[string]bool{}
		for r, vs := range byGroup[g] {
			res = append(res, r)
			for v := range vs {
				verbs[v] = true
			}
		}
		sort.Strings(res)
		var vl []string
		for v := range verbs {
			vl = append(vl, v)
		}
		sort.Strings(vl)
		fmt.Fprintf(&b, "  - apiGroups: [%q]\n    resources: [%s]\n    verbs: [%s]\n", g, strings.Join(res, ", "), strings.Join(vl, ", "))
	}
	return b.String()
}

// ServiceAccountGrant is the generic grant: a ServiceAccount bound to
// krino-reader, and how to issue it a token.
func ServiceAccountGrant(includeRBAC bool) string {
	return ReaderClusterRole(includeRBAC) + `---
apiVersion: v1
kind: Namespace
metadata:
  name: krino-system
---
apiVersion: v1
kind: ServiceAccount
metadata:
  name: krino-reader
  namespace: krino-system
automountServiceAccountToken: false
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata:
  name: krino-reader
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: ClusterRole
  name: krino-reader
subjects:
  - kind: ServiceAccount
    name: krino-reader
    namespace: krino-system
`
}

// subjectBinding binds krino-reader to a user or group the platform's own
// identity system provides (an IAM-mapped group, an Entra object ID, an SSO
// user), for platforms where Krino does not use a ServiceAccount.
func subjectBinding(kind, name string) string {
	return fmt.Sprintf(`---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata:
  name: krino-reader
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: ClusterRole
  name: krino-reader
subjects:
  - apiGroup: rbac.authorization.k8s.io
    kind: %s
    name: %q
`, kind, name)
}
