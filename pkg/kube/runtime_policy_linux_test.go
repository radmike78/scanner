package kube

import (
	"fmt"
	"net/http"
	"slices"
	"sync/atomic"
	"testing"
	"time"
)

func TestPolicyReconciliationAcrossRestart(t *testing.T) {
	var source runtimeServer
	var mode atomic.Int32
	const rbac = "/apis/rbac.authorization.k8s.io/v1/"
	source.policy = func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.RequestURI() {
		case rbac + "namespaces/public/roles/view":
			ns, version := "public", "a"
			switch mode.Load() {
			case 1:
				version = "b"
			case 2:
				ns = "other"
			case 3:
				http.Error(w, "withheld", 401)
				return
			}
			fmt.Fprintf(w, `{"kind":"Role","apiVersion":"rbac.authorization.k8s.io/v1","metadata":{"uid":"role","name":"view","namespace":%q,"resourceVersion":%q},"rules":[{"resourceNames":["withheld"]}]}`, ns, version)
		case rbac + "clusterroles/system:inspect":
			uid := "cluster"
			if mode.Load() == 1 {
				uid = "new"
			}
			fmt.Fprintf(w, `{"kind":"ClusterRole","apiVersion":"rbac.authorization.k8s.io/v1","metadata":{"uid":%q,"name":"system:inspect","resourceVersion":"9"}}`, uid)
		case rbac + "clusterrolebindings/group":
			http.Error(w, "withheld", 403)
		case "/apis/networking.k8s.io/v1/namespaces/public/networkpolicies/deny":
			http.Error(w, "withheld", 404)
		case "/api/v1/namespaces/public/serviceaccounts/reader":
			fmt.Fprint(w, `{"kind":"ServiceAccount","apiVersion":"v1","metadata":{"name":"reader","uid":"account","namespace":"public","resourceVersion":"x","deletionTimestamp":"2026-01-01T00:00:00Z"},"secrets":[{"name":"withheld"}]}`)
		default:
			t.Errorf("unexpected path %s", r.URL.RequestURI())
		}
	}
	profile := source.profile(t, "west")
	profile.PolicyPins = []ResourcePin{
		{"Role", "view", "role", "a"},
		{"ClusterRole", "system:inspect", "cluster", "9"},
		{"ClusterRoleBinding", "group", "binding", "7"},
		{"NetworkPolicy", "deny", "net", "4"},
		{"ServiceAccount", "reader", "account", "x"},
	}
	p := testReconciliationPolicy(t, profile)
	first := openReconciliation(t, p)
	source.unresolved.Store(true)
	first.reconcile()
	first.Close()
	r := openReconciliation(t, p)
	query := connectReader(t, r)
	cat := query(FreshQuery("catalog", "", ""))
	scope := cat.Scopes[0]
	if scope.PolicyCount != 5 || scope.ClusterPins != 2 || cat.Schedule[0].Drift != 1 || cat.Schedule[0].Unknown != 2 || source.calls.Load() != 10 {
		t.Fatal(cat)
	}
	read := func(action string) ReaderReply { return query(FreshQuery(action, "west", scope.Identity)) }
	saved := read("saved").Snapshot
	if saved == nil || len(saved.Policy) != 5 {
		t.Fatal("policy was lost")
	}
	for i, state := range []string{"matched", "matched", "forbidden", "not_found", "deleting"} {
		if saved.Policy[i].State != state {
			t.Fatal(saved.Policy)
		}
	}
	saved.Policy[0].Expected.Version = "other"
	if _, err := saved.Review(); err == nil {
		t.Fatal("baseline substitution accepted")
	}
	source.unresolved.Store(false)
	mode.Store(1)
	x := read("refresh").Snapshot
	if x == nil || x.Policy[0].State != "changed" || x.Policy[1].State != "replaced" || x.Delta.Policies != 2 || !x.Delta.Incomplete || x.Delta.Recovered != 1 || x.History[0].Unresolved != 1 || x.History[0].Drift != 1 || x.History[0].Unknown != 2 {
		t.Fatal(x)
	}
	source.unresolved.Store(true)
	y := read("refresh").Snapshot
	if y == nil || y.Delta.Lost != 1 || y.Delta.Policies != 0 || y.History[0].Drift != 3 || len(y.History) != 2 {
		t.Fatal(y)
	}
	inv, err := y.Review()
	if err != nil || inv.Rows[0].Digest != "" {
		t.Fatal("stale image reused")
	}
	r.Close()
	r = openReconciliation(t, p)
	query = connectReader(t, r)
	if z := read("saved").Snapshot; z == nil || len(z.History) != 2 || z.History[1] != x.History[0] {
		t.Fatal("checkpoint lost history")
	}
	r.history.expire(x.Captured.Add(time.Hour))
	if z := read("saved").Snapshot; z == nil || len(z.History) != 0 || z.Delta != nil {
		t.Fatal("expired trend exposed")
	}
	for _, m := range []int32{2, 3} {
		mode.Store(m)
		if read("refresh").Failure != "collection" || read("saved").Failure != "missing" {
			t.Fatal("bad scope or credential accepted")
		}
	}
	r.Close()
	profile.PolicyPins = slices.Clone(profile.PolicyPins)
	profile.PolicyPins[0].Version = "b"
	p.Readers[0] = profile
	if changed, err := NewRuntimeRelay(p); err == nil {
		changed.Close()
		t.Fatal("baseline changed without retiring archive")
	}
}

func TestPolicyReaderBounds(t *testing.T) {
	var source runtimeServer
	profile := source.profile(t, "west")
	p := ResourcePin{"Role", "reader", "uid", "4"}
	for _, pins := range [][]ResourcePin{
		{p, p}, {p, {"Role", "other", "uid", "4"}}, {{"Role", "../secrets", "uid", "4"}},
		{{"Secret", "test", "uid", "4"}}, {{"Role", "view", "uid", ""}}, {{"ClusterRole", "view?limit=1", "uid", "4"}},
		make([]ResourcePin, 9),
	} {
		profile.PolicyPins = pins
		if _, _, err := profile.client(); err == nil {
			t.Fatal("unsafe policy accepted", pins)
		}
	}
	profile.PolicyPins = []ResourcePin{p}
	profile.SystemUID, profile.NamespaceUID = "", ""
	if _, _, err := profile.client(); err == nil || source.calls.Load() != 0 {
		t.Fatal("policy without identity pins")
	}
	if validRelated([]ResourcePin{{"ClusterRole", "reader", "uid", "4"}}) {
		t.Fatal("canary scope expanded")
	}
}

func TestRuntimeTrendLimit(t *testing.T) {
	var a *ReaderSnapshot
	for i := 0; i < historyLimit+3; i++ {
		b := &ReaderSnapshot{Scope: ReaderScope{Alias: "west", Namespace: "public"}, Captured: time.Unix(int64(i+1), 0).UTC(), Inventory: []byte(podExample)}
		if _, err := runtimeDelta(a, b); err != nil || len(b.History) != min(i, historyLimit) {
			t.Fatal(err, i, len(b.History))
		}
		a = b
	}
	if a.History[historyLimit-1].Captured.Unix() != 3 {
		t.Fatal("wrong history order")
	}
}
