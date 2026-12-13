package kube

import (
	"fmt"
	"testing"
)

func policy(name, ns, spec string) []byte {
	return []byte(fmt.Sprintf(`{"apiVersion":"networking.k8s.io/v1","kind":"NetworkPolicy","metadata":{"name":%q,"namespace":%q},"spec":%s}`, name, ns, spec))
}

func TestPolicySelection(t *testing.T) {
	o, err := LoadFiles([]string{"testdata/cluster.json"})
	if err != nil {
		t.Fatal(err)
	}
	if o.policyCoverage("payments", nil) != nil {
		t.Fatal("missing inventory classified")
	}
	for _, p := range [][]byte{
		policy("api", "payments", `{"podSelector":{"matchLabels":{"app":"api"}}}`),
		policy("all", "payments", `{"podSelector":{},"policyTypes":["Egress"]}`),
		policy("other", "other", `{"podSelector":{},"egress":[{}]}`),
		policy("expr", "payments", `{"podSelector":{"matchExpressions":[{"key":"app","operator":"NotIn","values":["worker"]}]},"egress":[{}]}`),
	} {
		if err = o.AddObject(p); err != nil {
			t.Fatal(err)
		}
	}
	g, img := scanned()
	if Attach(g, img, o) != 2 {
		t.Fatal("wrong number of attachments")
	}
	for _, a := range g.Assets[1:] {
		w := a.Workload
		n := w.NetworkSelection
		if n == nil || w.Name == "api-7d9f" && (n.Ingress != 2 || n.Egress != 2 || w.Exposure != "internet") || w.Name == "worker-1" && (n.Ingress != 0 || n.Egress != 1) {
			t.Fatal(w.Name, n, w.Exposure)
		}
	}
	for _, bad := range []string{`{}`, `{"podSelector":null}`, `{"podSelector":{"matchLabel":{}}}`, `{"podSelector":{},"policyTypes":["Egress","Egress"]}`, `{"podSelector":{},"podSelector":{}}`, `{"podSelector":{"matchExpressions":[{"operator":"In","key":"app"}]}}`, `{"podSelector":{},"policyTypes":["Ingress"],"egress":[{}]}`} {
		if o.AddObject(policy("bad", "payments", bad)) == nil {
			t.Error("accepted", bad)
		}
	}
	if o.AddObject(policy("api", "payments", `{"podSelector":{}}`)) == nil {
		t.Error("duplicate policy")
	}
}

func TestExportLimits(t *testing.T) {
	if selects(map[string]string{"missing": ""}, map[string]string{}) {
		t.Fatal("absent service selector labels matched empty values")
	}
	o := NewObjects()
	raw := `{"kind":"Pod"}`
	for range 10 {
		raw = `{"kind":"List","items":[` + raw + `]}`
	}
	if o.AddObject([]byte(raw)) == nil {
		t.Fatal("deeply nested list accepted")
	}
	if o.add([]byte("kind: Service\nkind: Pod\n")) == nil || o.AddObject([]byte(`{"kind":"Pod","kind":"Service"}`)) == nil {
		t.Fatal("ambiguous object accepted")
	}
}
