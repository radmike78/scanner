package integrate

import (
	"bytes"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/radmike78/scanner/pkg/asset"
	"github.com/radmike78/scanner/pkg/kube"
	"github.com/radmike78/scanner/pkg/kubeclient"
)

func TestOptionalPolicyInventory(t *testing.T) {
	const policy = `{"metadata":{"name":"web","namespace":"team","annotations":{"info":"withheld"}},"spec":{"podSelector":{"matchLabels":{"app":"web"}},"policyTypes":["Egress"]}}`
	const controller = `{"metadata":{"name":"export","namespace":"team","annotations":{"info":"withheld"}},"spec":{"template":{"metadata":{"labels":{"app":"web"}},"spec":{"containers":[{"name":"web","image":"registry.example/lab:v1","args":["withheld"],"env":[{"name":"TEST","value":"withheld"}]}]}}}}`
	var calls atomic.Int32
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || strings.Contains(r.URL.Path, "secrets") {
			t.Error("unexpected access")
			w.WriteHeader(403)
			return
		}
		switch r.URL.Path {
		case "/apis":
			fmt.Fprint(w, `{"groups":[{"name":"apps"},{"name":"batch"},{"name":"networking.k8s.io"}]}`)
		case "/api/v1/namespaces":
			fmt.Fprint(w, `{"apiVersion":"v1","kind":"NamespaceList","items":[{"metadata":{"name":"team","annotations":{"info":"withheld"}}}]}`)
		case "/apis/apps/v1/replicasets":
			fmt.Fprintf(w, `{"apiVersion":"apps/v1","kind":"ReplicaSetList","items":[%s]}`, controller)
		case "/apis/batch/v1/jobs":
			fmt.Fprintf(w, `{"apiVersion":"batch/v1","kind":"JobList","items":[%s]}`, controller)
		case policyPath:
			switch calls.Add(1) {
			case 1:
				fmt.Fprintf(w, `{"apiVersion":"networking.k8s.io/v1","kind":"NetworkPolicyList","items":[%s]}`, policy)
			case 2:
				fmt.Fprintf(w, `{"apiVersion":"networking.k8s.io/v1","kind":"NetworkPolicyList","items":[%s,%s]}`, policy, policy)
			default:
				http.Error(w, "withheld", 403)
			}
		default:
			fmt.Fprint(w, `{"items":[]}`)
		}
	}))
	defer s.Close()
	c, err := kubeclient.New(kubeclient.Config{Server: s.URL, CAData: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: s.Certificate().Raw})})
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 4; i++ {
		fetch := CollectWithPolicies
		if i == 0 {
			fetch = Collect
		}
		inv, err := fetch(t.Context(), c)
		if err != nil || int(calls.Load()) != i {
			t.Fatal("unexpected policy access", err)
		}
		if (len(inv.Gaps) > 0) != (i >= 2) || strings.Contains(strings.Join(inv.Gaps, " "), "withheld") {
			t.Fatalf("gaps %v", inv.Gaps)
		}
		export, err := inv.ObjectsJSON()
		if err != nil || bytes.Contains(export, []byte("withheld")) {
			t.Fatal("unsafe export")
		}
		replayed := kube.NewObjects()
		if err = replayed.AddObject(export); err != nil {
			t.Fatal(err)
		}
		for _, objects := range []*kube.Objects{inv.Objects, replayed} {
			if len(objects.Namespaces) != 1 || objects.Namespaces[0] != "team" || len(objects.Workloads) != 2 {
				t.Fatal("incomplete inventory")
			}
			g := new(asset.Graph)
			if kube.Attach(g, &asset.Asset{Source: asset.Source{Reference: "registry.example/lab:v1"}}, objects) != 2 {
				t.Fatal("missing workload")
			}
			selection := g.Assets[0].Workload.NetworkSelection
			if (selection != nil) != (i == 1) || selection != nil && selection.Egress != 1 {
				t.Fatalf("incorrect policy coverage %+v", selection)
			}
		}
	}
	if strings.Contains(ReaderClusterRole(true), "networkpolicies") {
		t.Error("broadened default grant")
	}
}
