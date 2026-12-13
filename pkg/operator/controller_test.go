package operator

import (
	"context"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"

	api "github.com/radmike78/scanner/pkg/apis/krino/v1alpha1"
	"github.com/radmike78/scanner/pkg/kubeclient"
)

func testController(t *testing.T, h http.HandlerFunc) *Controller {
	t.Helper()
	var tokens atomic.Int32
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != fmt.Sprintf("Bearer local-%d", tokens.Load()) {
			t.Error("token not refreshed")
		}
		h(w, r)
	}))
	t.Cleanup(s.Close)
	cfg := kubeclient.Config{Server: s.URL, CAData: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: s.Certificate().Raw}), TokenSource: func(context.Context) (string, time.Time, error) {
		return fmt.Sprintf("local-%d", tokens.Add(1)), time.Now(), nil
	}}
	c, err := NewController("blue", cfg)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestControllerLifecycle(t *testing.T) {
	now := time.Date(2026, 3, 1, 0, 0, 0, 0, time.UTC)
	obj := metav1.ObjectMeta{Namespace: "blue", UID: "a", ResourceVersion: "1", Name: "item", Generation: 1}
	scan := api.Scan{ObjectMeta: obj}
	w := &api.WorkloadSelector{Selector: &metav1.LabelSelector{MatchLabels: map[string]string{"app": "x"}}}
	scan.Spec.Targets = []api.Target{{Workloads: w}, {Workloads: w}}
	ex := api.Exception{ObjectMeta: obj}
	ex.Spec.ExpiresAt = metav1.NewTime(now.Add(15 * 24 * time.Hour))
	var writes, gets atomic.Int32
	var fail atomic.Bool
	const base = "/apis/krino.dev/v1alpha1/namespaces/blue/"
	c := testController(t, func(rw http.ResponseWriter, r *http.Request) {
		if r.Method == "GET" && r.URL.Query().Get("limit") != "50" {
			t.Error("missing page limit")
		}
		switch r.Method + " " + r.URL.Path {
		case "GET " + base + "scans", "GET " + base + "exceptions":
			kind, item := "Scan", any(scan)
			if strings.HasSuffix(r.URL.Path, "exceptions") {
				kind, item = "Exception", ex
			}
			json.NewEncoder(rw).Encode(map[string]any{"apiVersion": group, "kind": kind + "List", "metadata": map[string]string{"resourceVersion": "123"}, "items": []any{item}})
		case "GET /api/v1/namespaces/blue/pods":
			gets.Add(1)
			if r.URL.Query().Get("continue") == "" {
				fmt.Fprint(rw, `{"apiVersion":"v1","kind":"PodList","metadata":{"resourceVersion":"5","continue":"a+b&c"},"items":[{"metadata":{"uid":"x","namespace":"blue","labels":{"app":"x"}},"status":{"containerStatuses":[{"imageID":"one","state":{"running":{}}},{"imageID":"two","state":{"terminated":{}}}],"ephemeralContainerStatuses":[{"imageID":"one","state":{"running":{}}}],"initContainerStatuses":[{"state":{"running":{}}}]}}]}`)
			} else {
				if r.URL.Query().Get("continue") != "a+b&c" {
					t.Error("lost cursor")
				}
				if fail.Load() {
					http.Error(rw, "sensitive", 403)
					return
				}
				fmt.Fprint(rw, `{"apiVersion":"v1","kind":"PodList","metadata":{"resourceVersion":"5"},"items":[{"metadata":{"uid":"y","namespace":"blue"},"status":{"containerStatuses":[{"imageID":"bad","state":{"running":{}}}]}}]}`)
			}
		case "PATCH " + base + "scans/item/status", "PATCH " + base + "exceptions/item/status":
			var doc map[string]json.RawMessage
			var m metav1.ObjectMeta
			if r.Header.Get("Content-Type") != "application/merge-patch+json" || json.NewDecoder(r.Body).Decode(&doc) != nil || len(doc) != 2 || json.Unmarshal(doc["metadata"], &m) != nil || m.ResourceVersion != "1" || m.UID != "a" {
				t.Error("unsafe status write")
			}
			writes.Add(1)
			var target any = &scan.Status
			if strings.Contains(r.URL.Path, "exceptions") {
				target = &ex.Status
			}
			if err := json.Unmarshal(doc["status"], target); err != nil {
				t.Error(err)
			}
			fmt.Fprint(rw, "{}")
		default:
			t.Errorf("unexpected request %s", r.URL.Path)
		}
	})
	run := func(days int) error { return c.Reconcile(t.Context(), now.Add(time.Duration(days)*24*time.Hour)) }
	if err := run(0); err != nil {
		t.Fatal(err)
	}
	cond := func(key string) metav1.Condition { return *meta.FindStatusCondition(scan.Status.Conditions, key) }
	if writes.Load() != 2 || ex.Status.State != "active" || scan.Status.Estate.Images != 1 || scan.Status.Estate.RunningContainers != 3 || cond("Ready").Status != "False" || cond("InventoryReady").Reason != "Observed" {
		t.Fatal(scan.Status, ex.Status)
	}
	if run(0) != nil || writes.Load() != 2 {
		t.Fatal("no-op wrote status")
	}
	if run(1) != nil || ex.Status.State != "expiring" {
		t.Fatal(ex.Status)
	}
	fail.Store(true)
	if err := run(15); err == nil || strings.Contains(err.Error(), "sensitive") || ex.Status.State != "expired" || scan.Status.Estate.Images != 0 || cond("InventoryReady").Reason != "InventoryUnavailable" {
		t.Fatal(err, scan.Status, ex.Status)
	}
	scan.Generation++
	w.Namespaces = []string{"red"}
	if run(16) != nil || cond("InventoryReady").Reason != "UnsupportedTarget" || cond("InventoryReady").ObservedGeneration != 2 || gets.Load() != 8 {
		t.Fatal("namespace boundary")
	}
	scan.Status.Phase = "Completed"
	if run(17) != nil || scan.Status.Phase != "Completed" {
		t.Fatal("overwrote completed assessment")
	}
}

func TestConflictRedirectAndCancel(t *testing.T) {
	var calls atomic.Int32
	c := testController(t, func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.Method == "PATCH" {
			http.Error(w, "conflict", 409)
			return
		}
		http.Redirect(w, r, "/other", 307)
	})
	if c.Reconcile(t.Context(), time.Now()) == nil || calls.Load() != 2 {
		t.Fatal("followed redirect")
	}
	m := metav1.ObjectMeta{Namespace: "blue", UID: "a", ResourceVersion: "1", Name: "item", Generation: 1}
	var e *kubeclient.StatusError
	if err := c.patch(t.Context(), "scans", m, nil); !errors.As(err, &e) || e.Code != 409 {
		t.Fatal(err)
	}
	for _, bad := range []string{"../secrets", "abc/123", "a?b", "a%20b", ""} {
		m.Name = bad
		if c.patch(t.Context(), "exceptions", m, nil) == nil {
			t.Fatal(bad)
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if !errors.Is(c.Reconcile(ctx, time.Now()), context.Canceled) || calls.Load() != 3 {
		t.Fatal("unexpected API calls")
	}
}

func BenchmarkPodInventory(b *testing.B) {
	pods := make([]pod, 1000)
	for i := range pods {
		pods[i].Status.ContainerStatuses = []container{{ImageID: "one"}}
		pods[i].Status.ContainerStatuses[0].State.Running = &struct{}{}
	}
	for b.Loop() {
		if n, err := count(b.Context(), pods, []labels.Selector{labels.Everything()}); err != nil || n.running != 1000 {
			b.Fatal(err)
		}
	}
}
