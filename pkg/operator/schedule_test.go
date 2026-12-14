package operator

import (
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	api "github.com/radmike78/scanner/pkg/apis/krino/v1alpha1"
	"github.com/radmike78/scanner/pkg/report"
	"k8s.io/apimachinery/pkg/api/meta"
)

func TestScheduleUTC(t *testing.T) {
	at := time.Date(2026, 12, 14, 3, 15, 2, 0, time.UTC).In(time.FixedZone("other", -8*3600))
	for expr, want := range map[string]bool{"*/15 2-5 * * 1": true, "15 3 10 12 1": true, "0,15 3 * 12 0": false, "0-30/10 * * * *": false, "0-30/5 * * * *": true, "0 0 * * *": false} {
		if got, err := cronMatch(expr, at); err != nil || got != want {
			t.Errorf("bad result for %q", expr)
		}
	}
	for _, expr := range []string{"", "0 * * * 7", "*/0 * * * *", "60 * * * *", "* * * * 1-0", "0 0 0 * *", "@daily", "0 0 * * * *", "* * * 0 *", "* * * 1, *", "* * * * -1"} {
		if _, err := cronMatch(expr, at); err == nil {
			t.Errorf("accepted %q", expr)
		}
	}
}

func TestScheduledHandoff(t *testing.T) {
	const base = "/apis/krino.dev/v1alpha1/namespaces/blue/"
	now := time.Date(2026, 12, 14, 3, 15, 2, 0, time.UTC)
	var mu sync.Mutex
	var item api.ScanSchedule
	item.Name, item.UID, item.Namespace, item.ResourceVersion, item.Generation = "clock", "uid", "blue", "v1", 1
	item.Spec.Schedule = "*/5 * * * *"
	var reads, patches int
	c := testController(t, func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		switch r.Method + " " + r.URL.Path {
		case "GET " + base + "scanschedules":
			body, _ := json.Marshal(item)
			fmt.Fprintf(w, `{"apiVersion":"krino.dev/v1alpha1","kind":"ScanScheduleList","metadata":{"resourceVersion":"1"},"items":[%s]}`, body)
		case "GET /api/v1/namespaces/blue/pods":
			reads++
			fmt.Fprint(w, `{"apiVersion":"v1","kind":"PodList","metadata":{"resourceVersion":"1"},"items":[{"metadata":{"uid":"pod","namespace":"blue"},"spec":{"containers":[{"name":"app"}]}}]}`)
		case "PATCH " + base + "scanschedules/clock/status":
			var s api.ScanSchedule
			if json.NewDecoder(r.Body).Decode(&s) != nil || s.UID != item.UID || s.ResourceVersion != item.ResourceVersion || !meta.IsStatusConditionFalse(s.Status.Conditions, "Ready") {
				t.Error("unsafe patch")
			}
			patches++
			if patches == 1 {
				http.Error(w, "conflict", 409)
				return
			}
			item.Status = s.Status
			fmt.Fprint(w, `{}`)
		default:
			t.Error("unexpected operation")
			http.Error(w, "forbidden", 403)
		}
	})
	pub, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	der, _ := x509.MarshalPKIXPublicKey(pub)
	p := report.PodPolicy{Schema: "krino.pod-policy/v1", Producer: fmt.Sprintf("%x", sha256.Sum256(der)), Cluster: "west", Namespace: "blue", ScheduleUID: "uid", Generation: 1, App: "checkout", From: now.Add(-time.Hour), Expires: now.Add(time.Hour), MaxAge: 600}
	raw, _ := json.Marshal(p)
	p.UID = "scan"
	mixed, _ := json.Marshal(p)
	if _, err := report.ParsePodPolicy(mixed, now); err == nil {
		t.Fatal("ambiguous scope")
	}
	dir := filepath.Join(t.TempDir(), "out")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	c.out = &handoff{policy: raw, scope: reportPolicy(t, raw, now), key: key, dir: dir}
	check := func(delta time.Duration, fail bool, n int, reason string) {
		t.Helper()
		err := c.schedules(t.Context(), base, now.Add(delta))
		mu.Lock()
		defer mu.Unlock()
		cond := meta.FindStatusCondition(item.Status.Conditions, "InventoryExported")
		if (err != nil) != fail || reads != n || reason != "" && (cond == nil || cond.Reason != reason) {
			t.Fatalf("at %v: %v reads %d cond %+v", delta, err, reads, cond)
		}
	}
	check(0, true, 1, "")
	check(time.Second, false, 1, "SignedInventory")
	check(2*time.Second, false, 1, "SignedInventory")
	check(time.Minute, false, 1, "Waiting")
	check(5*time.Minute, false, 2, "SignedInventory")
	mu.Lock()
	item.Spec.Suspend = true
	mu.Unlock()
	check(10*time.Minute, false, 2, "Suspended")
	mu.Lock()
	item.Spec.Suspend = false
	item.Generation++
	mu.Unlock()
	check(15*time.Minute, true, 2, "InvalidSchedule")
	mu.Lock()
	item.Generation--
	mu.Unlock()
	check(time.Hour, true, 2, "InvalidSchedule")
}
func reportPolicy(t *testing.T, raw []byte, at time.Time) report.PodPolicy {
	t.Helper()
	p, err := report.ParsePodPolicy(raw, at)
	if err != nil {
		t.Fatal(err)
	}
	return p
}
