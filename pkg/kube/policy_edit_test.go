package kube

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

const policyPod = `{"apiVersion":"v1","kind":"Pod","metadata":{"name":"api","namespace":"test","labels":{"app":"web"}},"spec":{"serviceAccountName":"reader","containers":[{"name":"web","image":"web:v1"}]}}`
const bindingSource = `{"apiVersion":"rbac.authorization.k8s.io/v1","kind":"RoleBinding","metadata":{"namespace":"test","name":"read-access","annotations":{"note":"withheld"}},"roleRef":{"apiGroup":"rbac.authorization.k8s.io","kind":"Role","name":"read"},"subjects":[{"kind":"ServiceAccount","name":"other","namespace":"test"},{"kind":"ServiceAccount","name":"reader","namespace":"test"}]}`
const permission = `{"apiVersion":"rbac.authorization.k8s.io/v1","kind":"Role","metadata":{"namespace":"test","name":"read"},"rules":[{"apiGroups":[""],"resources":["secrets"],"verbs":["get"]}]}`
const networkSource = `{"apiVersion":"networking.k8s.io/v1","kind":"NetworkPolicy","metadata":{"namespace":"test","name":"isolate"},"spec":{"podSelector":{"matchLabels":{"app":"web"}},"policyTypes":["Ingress","Egress"],"ingress":[{}, {"ports":[{"port":80}]}],"egress":[{}]}}`

func TestReversiblePolicy(t *testing.T) {
	for _, mode := range []string{"access", "ingress", "egress"} {
		t.Run(mode, func(t *testing.T) {
			files := map[string][]byte{"workload.yaml": []byte(policyPod)}
			source := networkSource
			if mode == "access" {
				files["support.yaml"] = []byte(permission)
				source = bindingSource
			}
			files["policy.json"] = []byte(source)
			files["other.yaml"] = []byte(strings.NewReplacer("isolate", "duplicate", "read-access", "duplicate").Replace(source))
			x, err := PreviewPolicy(files, mode)
			if err != nil || x.Before != 2 || x.After != 1 {
				t.Fatalf("%+v %v", x, err)
			}
			doc, _ := json.Marshal(x)
			if bytes.Contains(doc, []byte("withheld")) {
				t.Fatal("unrelated data leaked")
			}
			e := x.Edit
			next := source[:e.Offset] + source[e.Offset+len(e.Before):]
			if checksum([]byte(next)) != e.Candidate || next[:e.Offset]+e.Before+next[e.Offset:] != source {
				t.Fatal("wrong reverse bytes")
			}
			files["policy.json"] = []byte(next)
			if _, err = PreviewPolicy(files, mode); err == nil {
				t.Fatal("correction applied twice")
			}
			for _, invalid := range []string{strings.Replace(source, "test", "elsewhere", 1), strings.ReplaceAll(strings.ReplaceAll(source, "reader", "absent"), "web", "absent"), string(files["other.yaml"])} {
				files["policy.json"] = []byte(invalid)
				if _, err = PreviewPolicy(files, mode); err == nil {
					t.Fatal("scope mismatch accepted")
				}
			}
		})
	}
}

func TestRefuseUnisolatedEgress(t *testing.T) {
	files := map[string][]byte{"workload.yaml": []byte(policyPod), "policy.json": []byte(strings.Replace(networkSource, `"policyTypes":["Ingress","Egress"],`, "", 1))}
	if _, err := PreviewPolicy(files, "egress"); err == nil {
		t.Fatal("deletion could remove egress isolation")
	}
	files["policy.json"] = []byte(bindingSource)
	if _, err := PreviewPolicy(files, "access"); err == nil {
		t.Fatal("unknown role")
	}
	files["role.yaml"] = []byte(strings.Replace(permission, "secrets", "services", 1))
	if _, err := PreviewPolicy(files, "access"); err == nil {
		t.Fatal("unrelated permission")
	}
}
