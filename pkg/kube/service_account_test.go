package kube

import (
	"encoding/json"
	"strings"
	"testing"
)

const capturedDecision = `{"apiVersion":"authorization.k8s.io/v1","kind":"SubjectAccessReview","spec":{"user":"system:serviceaccount:test:reader","groups":["system:serviceaccounts:test","system:authenticated","system:serviceaccounts"],"resourceAttributes":{"verb":"get","resource":"secrets","namespace":"test"}},"status":{"allowed":false,"denied":true,"reason":"withheld"}}`
const submittedAccount = `{"apiVersion":"v1","kind":"ServiceAccount","metadata":{"name":"reader","namespace":"test"},"automountServiceAccountToken":false}`

func TestAccountEvidence(t *testing.T) {
	sources := map[string][]byte{
		"workload.yaml": []byte(policyPod), "role": []byte(permission), "binding": []byte(bindingSource),
		"account": []byte(submittedAccount), "review": []byte(capturedDecision),
	}
	x, err := ReviewAccount(sources)
	if err != nil || x.Account != "test/reader" || x.Bindings != 1 || len(x.Permissions) != 1 || !strings.Contains(x.Automount, "disables") || x.ExplicitProjection {
		t.Fatalf("%+v %v", x, err)
	}
	p := x.Permissions[0]
	if p.Operation != "get core/secrets" || !p.Disagreement || p.Observation != "denied" || len(p.Paths) != 1 || !strings.Contains(p.Paths[0], "RoleBinding/read-access") {
		t.Fatal(p)
	}
	b, err := json.Marshal(x)
	if err != nil || strings.Contains(string(b), "withheld") {
		t.Fatal("disclosed metadata")
	}
	for key, data := range sources {
		if x.Inputs[key] != checksum(data) {
			t.Fatal("source missing", key)
		}
	}
	sources["role"] = []byte(strings.Replace(permission, `"verbs"`, `"resourceNames":["hidden"],"verbs"`, 1))
	x, err = ReviewAccount(sources)
	if err != nil || len(x.Permissions) != 1 || x.Permissions[0].Disagreement || !strings.Contains(x.Permissions[0].Paths[0], "named objects") || strings.Contains(x.Permissions[0].Paths[0], "hidden") {
		t.Fatalf("named object scope %+v %v", x, err)
	}
	delete(sources, "role")
	sources["review"] = []byte(strings.Replace(capturedDecision, `"denied":true`, `"evaluationError":"withheld"`, 1))
	x, err = ReviewAccount(sources)
	if err != nil || len(x.Unresolved) != 1 || len(x.Permissions) != 1 || x.Permissions[0].Observation != "evaluation incomplete" {
		t.Fatalf("%+v %v", x, err)
	}
}

func TestAccountProjection(t *testing.T) {
	pod := strings.NewReplacer(`"containers"`, `"automountServiceAccountToken":true,"volumes":[{"name":"auth","projected":{"sources":[{"serviceAccountToken":{"path":"jwt"}}]}}],"containers"`, `"image":`, `"volumeMounts":[{"name":"auth","mountPath":"/tokens"}],"image":`).Replace(policyPod)
	for _, mounted := range []bool{true, false} {
		if !mounted {
			pod = strings.Replace(pod, `"name":"auth","mountPath"`, `"name":"data","mountPath"`, 1)
		}
		x, err := ReviewAccount(map[string][]byte{"workload.yaml": []byte(pod), "sa": []byte(submittedAccount)})
		if err != nil || !strings.Contains(x.Automount, "overriding") || x.ExplicitProjection != mounted {
			t.Fatalf("%+v %v", x, err)
		}
	}
}

func TestAccessScopeAndGroup(t *testing.T) {
	role := `{"apiVersion":"rbac.authorization.k8s.io/v1","kind":"ClusterRole","metadata":{"name":"executor"},"rules":[
	{"apiGroups":[""],"resources":["*/token","pods"],"resourceNames":["private"],"verbs":["create"]},
	{"apiGroups":["other"],"resources":["secrets"],"verbs":["get"]},
	{"apiGroups":[""],"resources":["nodes/proxy"],"verbs":["get"]}]}`
	binding := `{"apiVersion":"rbac.authorization.k8s.io/v1","kind":"RoleBinding","metadata":{"namespace":"test","name":"local"},"roleRef":{"apiGroup":"rbac.authorization.k8s.io","kind":"ClusterRole","name":"executor"},"subjects":[{"kind":"ServiceAccount","name":"reader"}]}`
	cluster := strings.NewReplacer(`"RoleBinding"`, `"ClusterRoleBinding"`, `"namespace":"test",`, "", `"ServiceAccount","name":"reader"`, `"Group","name":"system:serviceaccounts:test"`).Replace(binding)
	files := map[string][]byte{"workload.yaml": []byte(policyPod), "role": []byte(role), "local": []byte(binding)}
	x, err := ReviewAccount(files)
	if err != nil || len(x.Permissions) != 1 || x.Permissions[0].Operation != "create core/serviceaccounts/token" {
		t.Fatalf("%+v %v", x, err)
	}
	files["cluster"] = []byte(cluster)
	x, err = ReviewAccount(files)
	if err != nil || len(x.Permissions) != 2 || len(x.Permissions[0].Paths) != 2 || x.Permissions[1].Scope != "cluster" || len(x.Permissions[1].Paths) != 1 {
		t.Fatalf("%+v %v", x, err)
	}
	files["cluster"] = []byte(strings.Replace(cluster, "system:serviceaccounts:test", "system:serviceaccounts:other", 1))
	x, err = ReviewAccount(files)
	if err != nil || len(x.Permissions) != 1 || x.Bindings != 1 {
		t.Fatalf("%+v %v", x, err)
	}
}

func TestRejectUnboundInputs(t *testing.T) {
	for i, record := range []string{
		strings.Replace(capturedDecision, "authenticated", "other", 1),
		strings.Replace(capturedDecision, `"namespace":"test"`, `"namespace":"other"`, 1),
		strings.Replace(capturedDecision, `"verb"`, `"name":"private","verb"`, 1),
		strings.Replace(capturedDecision, `"allowed":false`, `"allowed":true`, 1),
		strings.Replace(submittedAccount, "reader", "other", 1),
		strings.Replace(bindingSource, `"namespace":"test"`, `"namespace":"other"`, 1),
		strings.Replace(permission, `"apiGroups"`, `"ApiGroups"`, 1), permission,
		`{"apiVersion":"v1","kind":"Secret","metadata":{"namespace":"test","name":"private"}}`,
	} {
		if _, err := ReviewAccount(map[string][]byte{"workload.yaml": []byte(policyPod), "role": []byte(permission), "record": []byte(record)}); err == nil {
			t.Errorf("accepted %d", i)
		}
	}
}

func TestNamespaceGrantRestrictions(t *testing.T) {
	for _, r := range []Rule{
		{APIGroups: []string{"other"}, Resources: []string{"*"}, Verbs: []string{"*"}},
		{APIGroups: []string{""}, Resources: []string{"pods"}, Verbs: []string{"create"}, ResourceNames: []string{"app"}},
		{APIGroups: []string{""}, Resources: []string{"nodes/proxy"}, Verbs: []string{"get"}},
		{APIGroups: []string{rbacGroup}, Resources: []string{"clusterrolebindings"}, Verbs: []string{"update"}},
	} {
		if len(risks(r, "test")) != 0 {
			t.Fatal("wrong scope", r)
		}
	}
	r := Rule{APIGroups: []string{""}, Resources: []string{"serviceaccounts"}, Verbs: []string{"impersonate"}}
	if len(risks(r, "test")) == 0 {
		t.Fatal("missing namespaced permission")
	}
}
