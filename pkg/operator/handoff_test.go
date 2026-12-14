package operator

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/radmike78/scanner/internal/platform"
	"github.com/radmike78/scanner/internal/privatefile"
	api "github.com/radmike78/scanner/pkg/apis/krino/v1alpha1"
	"github.com/radmike78/scanner/pkg/report"
	"k8s.io/apimachinery/pkg/api/meta"
)

type bundle struct {
	policy, public, body, sig []byte
	key                       ed25519.PrivateKey
	now                       time.Time
}

func collect(t *testing.T, generation int) bundle {
	t.Helper()
	return collectWithSensor(t, generation, false)
}

func collectWithSensor(t *testing.T, generation int, runtime bool) bundle {
	t.Helper()
	const base = "/apis/krino.dev/v1alpha1/namespaces/blue/"
	var patched atomic.Bool
	c := testController(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.Method + " " + r.URL.Path {
		case "GET " + base + "exceptions":
			fmt.Fprint(w, `{"apiVersion":"krino.dev/v1alpha1","kind":"ExceptionList","metadata":{"resourceVersion":"1"},"items":[]}`)
		case "GET " + base + "scans":
			fmt.Fprintf(w, `{"apiVersion":"krino.dev/v1alpha1","kind":"ScanList","metadata":{"resourceVersion":"1"},"items":[{"metadata":{"name":"item","uid":"scan-1","namespace":"blue","generation":%d,"resourceVersion":"1"},"spec":{"targets":[{"workloads":{"selector":{"matchLabels":{"app":"x"}}}},{"workloads":{"selector":{"matchLabels":{"app":"x"}}}}]}}]}`, generation)
		case "GET /api/v1/namespaces/blue/pods":
			fmt.Fprintf(w, `{"apiVersion":"v1","kind":"PodList","metadata":{"resourceVersion":"1"},"items":[
 {"metadata":{"uid":"p1","namespace":"blue","labels":{"app":"x"},"annotations":{"private":"sentinel"}},"spec":{"containers":[{"name":"c","env":[{"name":"private","value":"sentinel"}]}],"initContainers":[{"name":"init","securityContext":{"privileged":true}}],"ephemeralContainers":[{"name":"debug"}]},"status":{"containerStatuses":[{"name":"c","imageID":"docker-pullable://sentinel/private@sha256:%s","state":{"running":{}}}]}},
 {"metadata":{"uid":"p2","namespace":"blue","labels":{"app":"y"}}}]}`, strings.Repeat("a", 64))
		case "PATCH " + base + "scans/item/status":
			var s api.Scan
			if json.NewDecoder(r.Body).Decode(&s) != nil || s.Status.Phase != "InventoryOnly" || !meta.IsStatusConditionFalse(s.Status.Conditions, "Ready") || meta.IsStatusConditionTrue(s.Status.Conditions, "InventoryExported") != (generation == 1) {
				t.Error("incorrect export status")
			}
			patched.Store(true)
			fmt.Fprint(w, `{}`)
		default:
			t.Error("unexpected API operation")
			http.Error(w, "denied", 403)
		}
	})
	pub, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	priv, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Add(-time.Second)
	p := report.PodPolicy{Schema: "krino.pod-policy/v1", Producer: fmt.Sprintf("%x", sha256.Sum256(der)), Cluster: "west", Namespace: "blue", UID: "scan-1", Generation: 1, App: "checkout", From: now.Add(-time.Hour), Expires: now.Add(time.Hour), MaxAge: 600}
	sensorPub, sensor, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	if runtime {
		sensorDER, _ := x509.MarshalPKIXPublicKey(sensorPub)
		p.Sensor = fmt.Sprintf("%x", sha256.Sum256(sensorDER))
	}
	data, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	out := filepath.Join(dir, "out")
	if err := os.Mkdir(out, 0700); err != nil {
		t.Fatal(err)
	}
	policy, secret := filepath.Join(dir, "policy"), filepath.Join(dir, "key")
	if err := os.WriteFile(policy, data, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(secret, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: priv}), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(secret, 0644); err != nil || c.ConfigureHandoff(policy, secret, out) == nil {
		t.Fatal("exposed key accepted")
	}
	if err := os.Chmod(secret, 0600); err != nil {
		t.Fatal(err)
	}
	if err := c.ConfigureHandoff(policy, secret, out); err != nil {
		t.Fatal(err)
	}
	if runtime {
		if c.ConfigureFalco("") == nil {
			t.Fatal("missing sensor path")
		}
		write := func(name string, data []byte) string {
			path := filepath.Join(dir, name)
			if err := os.WriteFile(path, data, 0600); err != nil {
				t.Fatal(err)
			}
			return path
		}
		keyDER, _ := x509.MarshalPKCS8PrivateKey(sensor)
		priv := write("sensor", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}))
		line := []byte(fmt.Sprintf(`{"time":%q,"priority":"Alert","rule":"private-rule","output":"private-command","output_fields":{"k8s.pod.uid":"p1","k8s.ns.name":"blue","k8s.cluster.name":"west"}}`, now.Add(-time.Minute).Format(time.RFC3339Nano)))
		proof, err := ExportFalco(policy, priv, write("events", line), now)
		if err != nil {
			t.Fatal(err)
		}
		for _, bad := range [][]byte{nil, append(append(bytes.Clone(line), '\n'), line...), bytes.ReplaceAll(line, []byte("west"), []byte("east")), bytes.ReplaceAll(line, []byte("Alert"), []byte("Other")), bytes.Repeat([]byte{'x'}, 65537)} {
			if _, err := report.SignFalco(data, bad, sensor, now); err == nil {
				t.Fatal("invalid stream accepted")
			}
		}
		if _, err := report.SignFalco(data, line, key, now); err == nil {
			t.Fatal("wrong signer")
		}
		if _, err := report.PodSnapshotWithFalco(data, now, []report.PodRecord{{UID: "p2", Containers: 1, Unresolved: 1}}, proof); err == nil {
			t.Fatal("different pod")
		}
		if err := c.ConfigureFalco(write("proof", proof)); err != nil {
			t.Fatal(err)
		}
	}
	err = c.Reconcile(t.Context(), now)
	if !patched.Load() {
		t.Fatal("missing patch")
	}
	body, readErr := privatefile.Read(filepath.Join(out, "snapshot.json"), 4<<20)
	if generation != 1 {
		if err == nil || readErr == nil {
			t.Fatal("obsolete scope published")
		}
		return bundle{}
	}
	if err != nil || readErr != nil {
		t.Fatal(err, readErr)
	}
	sig, err := privatefile.Read(filepath.Join(out, "snapshot.sig"), 64)
	if err != nil {
		t.Fatal(err)
	}
	return bundle{data, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}), body, sig, key, now}
}

func TestSignedOperatorInventory(t *testing.T) {
	b := collect(t, 1)
	p, err := report.VerifyPodSnapshot(b.body, b.sig, b.public, b.policy, b.now)
	if err != nil {
		t.Fatal(err)
	}
	if p.Totals.Assets != 1 || p.Totals.Gaps != 4 || p.Totals.Instances != 0 || p.Coverage[0].Asset != "west/blue/p1" || bytes.Contains(b.body, []byte("sentinel")) {
		t.Fatal("incorrect projection")
	}
	for _, expected := range []string{`"unresolved":2`, strings.Repeat("a", 64), `"host_access":true`} {
		if !bytes.Contains(b.body, []byte(expected)) {
			t.Error("missing projected field", expected)
		}
	}
	reject := func(body, sig, policy []byte, at time.Time) {
		t.Helper()
		if _, err := report.VerifyPodSnapshot(body, sig, b.public, policy, at); err == nil {
			t.Error("accepted invalid inventory")
		}
	}
	reject(b.body, b.sig, b.policy, b.now.Add(600*time.Second))
	reject(b.body, b.sig, b.policy, b.now.Add(-time.Second))
	reject(b.body, b.sig, bytes.ReplaceAll(b.policy, []byte("west"), []byte("east")), b.now)
	reject(b.body, make([]byte, 64), b.policy, b.now)
	forged := bytes.ReplaceAll(b.body, []byte("unavailable"), []byte("complete"))
	reject(forged, ed25519.Sign(b.key, forged), b.policy, b.now)
	collect(t, 2)
}

func TestOperatorDatabaseHandoff(t *testing.T) {
	dir := os.Getenv("KRINO_TEST_CONFIG_DIR")
	if dir == "" {
		t.Skip("requires disposable PostgreSQL")
	}
	ctx := t.Context()
	open := func(name string) *platform.Store {
		s, err := platform.Open(ctx, filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { s.Close() })
		return s
	}
	b := collectWithSensor(t, 1, true)
	app, reader, other, worker := open("app_a"), open("read_a"), open("app_b"), open("work_a")
	if err := app.Track(ctx, "pods", b.policy, 300); err != nil {
		t.Fatal(err)
	}
	budget := platform.Budget{CPU: 250, Memory: 128, Scratch: 1}
	req := platform.Request{Format: "snapshot", Source: b.body, Need: budget, Timeout: 300, Attempts: 2}
	first, err := app.Renew(ctx, "pods", b.policy, b.public, b.sig, req)
	if err != nil || !first.Created {
		t.Fatal("renew", err)
	}
	repeat, err := app.Renew(ctx, "pods", b.policy, b.public, b.sig, req)
	if err != nil || repeat.Created || repeat.Job != first.Job {
		t.Fatal("duplicate", err)
	}
	if _, err := reader.Current(ctx, "pods", b.policy, b.public); err == nil {
		t.Fatal("pending job current")
	}
	w, err := worker.Register(ctx, budget)
	if err != nil {
		t.Fatal(err)
	}
	if state, err := w.Process(ctx); err != nil || state != "partial" {
		t.Fatal("expected partial", state, err)
	}
	if err := w.Drain(ctx); err != nil {
		t.Fatal(err)
	}
	p, err := reader.Current(ctx, "pods", b.policy, b.public)
	if err != nil || p.Totals.Gaps != 4 || p.Authentication == nil {
		t.Fatal("current", err)
	}
	items, err := reader.List(ctx, "inventory", first.Job, 0)
	if err != nil || !bytes.Contains(items, []byte("west/blue/p1")) {
		t.Fatal("inventory", err)
	}
	if _, err := other.Current(ctx, "pods", b.policy, b.public); err == nil {
		t.Fatal("cross tenant read")
	}
}

func TestProjectionBoundaries(t *testing.T) {
	b := collect(t, 1)
	rec := report.PodRecord{UID: "pending", Containers: 1, Unresolved: 1}
	body, err := report.PodSnapshot(b.policy, b.now, []report.PodRecord{rec})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := report.VerifyPodSnapshot(body, ed25519.Sign(b.key, body), b.public, b.policy, b.now); err != nil {
		t.Fatal(err)
	}
	for _, records := range [][]report.PodRecord{nil, {rec, rec}, {{UID: "p", Containers: 1}}, {{UID: "p", Containers: 1, Images: []string{"tag"}}}} {
		if _, err := report.PodSnapshot(b.policy, b.now, records); err == nil {
			t.Error("accepted ambiguous inventory")
		}
	}
	var p pod
	p.Spec.Containers = []declared{{Name: "main"}}
	p.Status.ContainerStatuses = []container{{Name: "main"}, {Name: "main"}}
	if _, err := projectPod(p); err == nil {
		t.Error("accepted duplicate status")
	}
	p.Status.ContainerStatuses = nil
	p.Spec.EphemeralContainers = []declared{{Name: "main"}}
	if _, err := projectPod(p); err == nil {
		t.Error("accepted duplicate name")
	}
}

func TestIndependentFalcoEvidence(t *testing.T) {
	b := collectWithSensor(t, 1, true)
	p, err := report.VerifyPodSnapshot(b.body, b.sig, b.public, b.policy, b.now)
	if err != nil || p.Totals.Gaps != 4 || bytes.Contains(b.body, []byte("private-")) || !bytes.Contains(b.body, []byte(`"urgent_alerts":1`)) || !p.Authentication.ValidUntil.Equal(b.now.Add(9*time.Minute)) {
		t.Fatal("bad runtime projection", err)
	}
	if _, err := report.VerifyPodSnapshot(b.body, b.sig, b.public, b.policy, b.now.Add(9*time.Minute)); err == nil {
		t.Fatal("stale alert revived")
	}
	for _, field := range []string{"urgent_alerts", "urgent", "total"} {
		forged := bytes.ReplaceAll(b.body, []byte(`"`+field+`":1`), []byte(`"`+field+`":0`))
		if bytes.Equal(forged, b.body) {
			t.Fatal("field missing", field)
		}
		if _, err := report.VerifyPodSnapshot(forged, ed25519.Sign(b.key, forged), b.public, b.policy, b.now); err == nil {
			t.Fatal("operator altered sensor claim", field)
		}
	}
}
