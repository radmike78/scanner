package kube

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	v2 "encoding/json/v2"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

const canary = `{"apiVersion":"apps/v1","kind":"Deployment","metadata":{"namespace":"krino-trial-local","name":"web","uid":"cfe84741-6881-4686-9519-26b3f1dbd16a","resourceVersion":"100","generation":1,"labels":{"krino.dev/disposable":"true"}},"spec":{"replicas":1,"selector":{"matchLabels":{"app":"trial"}},"template":{"metadata":{"labels":{"app":"trial"}},"spec":{"automountServiceAccountToken":false,"containers":[{"name":"web","image":"` + firstImage + `","securityContext":{"runAsNonRoot":true,"privileged":false,"allowPrivilegeEscalation":false,"capabilities":{"drop":["ALL"]},"seccompProfile":{"type":"RuntimeDefault"}},"resources":{"limits":{"cpu":"250m","memory":"128Mi"}},"readinessProbe":{"httpGet":{"path":"/ready","port":8080}},"livenessProbe":{"httpGet":{"path":"/live","port":8080}}}]}}},"status":{"observedGeneration":1,"replicas":1,"readyReplicas":1,"updatedReplicas":1,"availableReplicas":1,"conditions":[{"type":"Available","status":"True"},{"type":"Progressing","status":"True","reason":"NewReplicaSetAvailable"}]}}`

func TestDisposableRollout(t *testing.T) {
	for _, mode := range []string{"related-pass", "related-before", "related-admission", "related-after", "related-restore", "related-signature", "success", "relay", "app-good", "app-wrong", "app-rollback", "app-baseline", "app-changed", "failure", "expired", "drift", "admission", "mismatch", "redirect", "missing", "wrong-key", "cancel", "lost", "changed", "bad-recovery", "untrusted", "cross-tenant", "recovery-unhealthy", "same-key", "journal", "external"} {
		t.Run(mode, func(t *testing.T) { checkTrial(t, mode, false) })
	}
}

// TestControlledDeployment has no user-selectable input, target, credentials
// or file paths. A fresh local test authority is discarded after each run.
func TestControlledDeployment(t *testing.T) {
	checkTrial(t, "success", os.Getenv("KRINO_STAGE_DEMO") == "1")
}

func checkTrial(t *testing.T, mode string, emit bool) {
	t.Helper()
	original := []byte(canary)
	r, err := PreviewChange(original, "web", nextDigest, true)
	if err != nil {
		t.Fatal(err)
	}
	next, err := RenderCandidate(original, r)
	if err != nil {
		t.Fatal(err)
	}
	var calls, writes atomic.Int32
	var lock sync.Mutex
	version := 1
	var preview []byte
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		lock.Lock()
		defer lock.Unlock()
		calls.Add(1)
		if req.URL.Path == "/apis/networking.k8s.io/v1/namespaces/krino-trial-local/networkpolicies/limited" {
			if req.Method != "GET" || req.Header.Get("Authorization") != "Bearer test-only" || !strings.HasPrefix(mode, "related-") {
				t.Error("unexpected related resource access")
			}
			rv := "312"
			if mode == "related-before" || mode == "related-admission" && len(preview) > 0 || mode == "related-after" && version == 2 || mode == "related-restore" && version == 3 {
				rv = "313"
			}
			_, _ = fmt.Fprintf(w, `{"kind":"NetworkPolicy","apiVersion":"networking.k8s.io/v1","metadata":{"namespace":"krino-trial-local","name":"limited","uid":"policy-uid","resourceVersion":%q}}`, rv)
			return
		}
		if req.URL.Path != "/apis/apps/v1/namespaces/krino-trial-local/deployments/web" || req.Header.Get("Authorization") != "Bearer test-only" {
			t.Error("unexpected scope")
			w.WriteHeader(403)
			return
		}
		if mode == "redirect" {
			http.Redirect(w, req, "/other", 307)
			return
		}
		generation := version
		if req.Method == http.MethodPatch {
			if req.Header.Get("Content-Type") != "application/json-patch+json" || req.URL.Query().Get("fieldValidation") != "Strict" {
				t.Error("patch validation missing")
			}
			b, err := io.ReadAll(req.Body)
			var ops []PatchOperation
			if err != nil || json.Unmarshal(b, &ops) != nil || len(ops) < 4 || ops[0].Op != "test" || ops[0].Path != "/metadata/uid" || ops[0].Value != "cfe84741-6881-4686-9519-26b3f1dbd16a" ||
				ops[1].Path != "/metadata/resourceVersion" || ops[1].Value != strconv.Itoa(version*100) || ops[2].Path != "/metadata/generation" || ops[2].Value != float64(version) {
				t.Error("missing conflict fence")
				w.WriteHeader(409)
				return
			}
			edits := r.Patch
			if version == 2 {
				edits = r.RollbackPatch
			}
			got, _ := json.Marshal(ops[3:])
			want, _ := json.Marshal(edits)
			if !bytes.Equal(got, want) {
				t.Error("unexpected edits")
				w.WriteHeader(409)
				return
			}
			generation++
			if req.URL.Query().Get("dryRun") == "All" {
				if mode == "bad-recovery" && version == 2 {
					http.Error(w, "private-rejection", 403)
					return
				}
				preview = b
			} else {
				if !bytes.Equal(b, preview) {
					t.Error("request differs from dry run")
				}
				writes.Add(1)
				version = generation
				if version == 2 && mode == "cancel" {
					cancel()
				}
				if version == 2 && mode == "lost" {
					http.Error(w, "private-rejection", 500)
					return
				}
			}
		} else if req.Method != http.MethodGet {
			t.Error("unexpected method")
			w.WriteHeader(403)
			return
		}
		doc := original
		if generation == 2 {
			doc = next
		}
		var m map[string]any
		if err := json.Unmarshal(doc, &m); err != nil {
			t.Error(err)
			return
		}
		meta := m["metadata"].(map[string]any)
		meta["generation"] = generation
		meta["resourceVersion"] = strconv.Itoa(generation * 100)
		if mode == "drift" {
			meta["resourceVersion"] = "changed"
		}
		if mode == "changed" && version == 2 {
			meta["uid"] = "changed"
		}
		if mode == "admission" && generation == 2 {
			m["spec"].(map[string]any)["replicas"] = 2
		}
		status := m["status"].(map[string]any)
		status["observedGeneration"] = generation
		if generation == 2 && mode == "failure" || generation == 3 && mode == "recovery-unhealthy" {
			status["conditions"] = []map[string]any{{"type": "Progressing", "status": "False"}}
		}
		if err := json.NewEncoder(w).Encode(m); err != nil && mode != "cancel" {
			t.Error(err)
		}
	}))
	defer s.Close()
	key := func() ed25519.PrivateKey {
		_, priv, err := ed25519.GenerateKey(nil)
		if err != nil {
			t.Fatal(err)
		}
		return priv
	}
	stage, recovery, recorder := key(), key(), key()
	a := RolloutAuthority{Tenant: "local", Deployment: "web", Server: s.URL, Certificate: checksum(s.Certificate().Raw), StageKey: stage[32:], RecoveryKey: recovery[32:], RecorderKey: recorder[32:]}
	if strings.HasPrefix(mode, "related-") {
		a.Related = []ResourcePin{{Kind: "NetworkPolicy", Name: "limited", UID: "policy-uid", Version: "312"}}
	}
	cfg := RolloutConfig{Authority: a, Journal: t.TempDir(), Token: "test-only", CA: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: s.Certificate().Raw}), RecorderSeed: recorder.Seed()}
	if err := os.Chmod(cfg.Journal, 0700); err != nil {
		t.Fatal(err)
	}
	if strings.HasPrefix(mode, "app-") {
		app := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method != "GET" || r.Header.Get("Authorization") != "" || r.URL.RequestURI() != "/readyz" {
				t.Error("application request outside scope")
			}
			n := writes.Load()
			value := "old"
			if n == 1 {
				value = "new"
			}
			if n == 0 && mode == "app-baseline" || n == 1 && mode == "app-wrong" || n == 2 && mode == "app-rollback" {
				value = "wrong"
			}
			_, _ = io.WriteString(w, value)
		}))
		defer app.Close()
		a.Check = &CanaryCheck{Server: app.URL, Certificate: checksum(app.Certificate().Raw), Baseline: checksum([]byte("old")), Candidate: checksum([]byte("new"))}
		cfg.Authority = a
		cfg.ApplicationCA = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: app.Certificate().Raw})
	}
	q := RolloutRequest{Original: original, Review: r, Expires: time.Now().Unix() + 300}
	if mode == "expired" {
		q.Expires -= 360
	}
	if mode == "untrusted" {
		a.Certificate = strings.Repeat("b", 64)
		cfg.Authority = a
	}
	change, revert, err := RolloutMessages(a, q)
	if err != nil {
		t.Fatal(err)
	}
	q.Stage = ed25519.Sign(stage, change)
	q.Recovery = ed25519.Sign(recovery, revert)
	switch mode {
	case "related-signature":
		cfg.Authority.Related[0].Version = "313"
	case "app-changed":
		cfg.Authority.Check.Baseline = checksum([]byte("changed"))
	case "missing":
		q.Recovery = nil
	case "wrong-key":
		q.Recovery = ed25519.Sign(stage, revert)
	case "same-key":
		cfg.Authority.RecoveryKey = a.StageKey
	case "journal":
		if err := os.Chmod(cfg.Journal, 0755); err != nil {
			t.Fatal(err)
		}
	case "external":
		cfg.Authority.Server = "https://example.invalid:9000"
	case "cross-tenant":
		cfg.Authority.Tenant = "other"
	case "mismatch":
		q.Review.Patch[0].Path = "/spec"
	}
	encoded, err := v2.Marshal(q)
	if err != nil {
		t.Fatal(err)
	}
	var decoded RolloutRequest
	if err = v2.Unmarshal(encoded, &decoded, v2.RejectUnknownMembers(true)); err != nil {
		t.Fatal(err)
	}
	var out []byte
	if mode == "relay" {
		out = relayCanary(t, cfg, decoded)
		mode = "success"
	} else {
		out, err = RunRollout(ctx, cfg, decoded)
	}
	if (err == nil) != (mode == "related-pass" || mode == "success" || mode == "app-good") {
		t.Fatalf("unexpected error %v %s", err, out)
	}
	switch mode {
	case "related-signature", "app-changed", "expired", "wrong-key", "missing", "cross-tenant", "mismatch", "journal", "same-key", "external":
		if len(out) != 0 || calls.Load() != 0 {
			t.Fatal("invalid permit contacted cluster")
		}
		return
	}
	if bytes.Contains(out, []byte("private-rejection")) || bytes.Contains(out, []byte(cfg.Token)) {
		t.Fatal("secret reflected")
	}
	res, err := VerifyRollout(out, a.RecorderKey)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = VerifyRollout(out, a.StageKey); err == nil {
		t.Fatal("wrong verification key accepted")
	}
	tampered := bytes.Replace(out, []byte("local"), []byte("other"), 1)
	if _, err = VerifyRollout(tampered, a.RecorderKey); err == nil {
		t.Fatal("tampered record accepted")
	}
	if _, err = RunRollout(t.Context(), cfg, decoded); err == nil {
		t.Error("approval replayed")
	}
	want, n := "dry-run-failed", int32(0)
	switch mode {
	case "success":
		want, n = "passed-recovered", 2
		if emit {
			break
		}
		for name, b := range map[string][]byte{"manifest.json": original, "receipt.json": out, "recorder.pub": a.RecorderKey, "digest.txt": []byte(nextDigest), "request.json": encoded} {
			if err := os.WriteFile(filepath.Join(t.ArtifactDir(), name), b, 0600); err != nil {
				t.Fatal(err)
			}
		}
	case "related-pass":
		if res.Related == "" || !res.BeforeRelated || !res.AfterRelated || !res.RestoredRelated {
			t.Fatal("missing resource evidence")
		}
		want, n = "passed-recovered", 2
	case "app-good":
		if !res.BaselineChecked || !res.CandidateChecked || !res.RestoreChecked || res.Application == "" {
			t.Error("missing application checks")
		}
		want, n = "passed-recovered", 2
	case "related-after", "failure", "cancel", "lost", "app-wrong":
		want, n = "failed-recovered", 2
	case "related-restore", "app-rollback", "recovery-unhealthy":
		want, n = "recovery-required", 2
	case "changed", "bad-recovery":
		want, n = "recovery-required", 1
	}
	if res.State != want || writes.Load() != n {
		t.Errorf("observed %+v, %d writes, expected %s and %d", res, writes.Load(), want, n)
	}
	if emit && !t.Failed() {
		record, err := json.Marshal(struct {
			Receipt json.RawMessage `json:"receipt"`
			Key     []byte          `json:"key"`
		}{out, a.RecorderKey})
		if err != nil {
			t.Fatal(err)
		}
		fmt.Printf("KRINO_STAGE_RECEIPT=%s\n", record)
	}
	t.Logf("state %s, writes %d", res.State, writes.Load())
}
