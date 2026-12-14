package console

import (
	"bytes"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/json/v2"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestCandidateEvidence(t *testing.T) {
	dir := t.TempDir()
	write := func(name string, data []byte) string {
		path := filepath.Join(dir, name)
		must(t, os.WriteFile(path, data, 0600))
		return path
	}
	encode := func(x any) []byte { data, err := json.Marshal(x); must(t, err); return data }
	key := func(name string) (string, ed25519.PrivateKey, string) {
		pub, priv, err := ed25519.GenerateKey(nil)
		must(t, err)
		der, err := x509.MarshalPKIXPublicKey(pub)
		must(t, err)
		return write(name, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})), priv, hashHex(der)
	}
	now := time.Now().UTC()
	order := TestOrder{Schema: "krino.test-order/v1", Tenant: "blue", App: "checkout", Baseline: "sha256:" + hashHex([]byte("original")), Candidate: "sha256:" + hashHex([]byte("candidate")), Approved: now.Add(-time.Hour), Expires: now.Add(time.Hour)}
	orderBytes, err := order.Bytes()
	must(t, err)
	var files TestFiles
	var runner, assessor ed25519.PrivateKey
	var pin string
	files.Runner, runner, _ = key("runner")
	files.Assessor, assessor, pin = key("assessor")
	files.TestLog = write("tests", []byte("synthetic test log"))
	files.RollbackLog = write("rollback", []byte("synthetic rollback log"))
	type doc = map[string]any
	engines, runs := []doc{}, []doc{}
	names := []string{"trivy", "grype", "clair", "krino"}
	for _, name := range names {
		engines = append(engines, doc{"engine": name, "version": "fixture", "feed": "synthetic"})
		runs = append(runs, doc{"engine": name, "version": "fixture", "feed": "synthetic", "source_sha256": hashHex([]byte(name)), "status": "complete", "observations": []doc{}})
	}
	files.Policy = write("policy", encode(doc{"schema": "krino.coverage/v1", "producer_key_sha256": pin, "valid_from": order.Approved, "expires_at": order.Expires, "max_age_seconds": 3600, "assets": []doc{{"id": order.Candidate, "kind": "container", "application": order.App, "engines": engines}}}))
	receipt := testReceipt{Schema: "krino.test-receipt/v1", Order: hashHex(orderBytes), Started: now.Add(-time.Minute * 5), Finished: now, TestsPassed: true, Restored: order.Baseline, TestLog: hashHex([]byte("synthetic test log")), RollbackLog: hashHex([]byte("synthetic rollback log"))}
	check := func(ok bool) {
		t.Helper()
		raw := encode(doc{"schema": "krino.snapshot/v1", "captured_at": now.Add(-time.Minute), "assets": []doc{{"id": order.Candidate, "kind": "container", "application": order.App, "expected": names, "runs": runs}}})
		files.Snapshot = write("snapshot", raw)
		files.SnapshotSignature = write("snapshot.sig", ed25519.Sign(assessor, raw))
		receipt.Snapshot = hashHex(raw)
		data := encode(receipt)
		files.Receipt = write("receipt", data)
		files.Signature = write("receipt.sig", ed25519.Sign(runner, data))
		result, err := VerifyCandidate(order, files)
		if (err == nil) != ok || bytes.Contains(result, []byte("synthetic")) {
			t.Fatalf("accepted=%v want=%v error=%v", err == nil, ok, err)
		}
	}
	check(true)
	receipt.Restored = order.Candidate
	check(false)
	receipt.Restored = order.Baseline
	receipt.TestsPassed = false
	check(false)
	receipt.TestsPassed = true
	order.Tenant = "green"
	check(false)
	order.Tenant = "blue"
	runs[0]["status"] = "partial"
	check(false)
	runs[0]["status"] = "complete"
	runs[0]["source_sha256"] = runs[1]["source_sha256"]
	check(false)
	runs[0]["source_sha256"] = hashHex([]byte("trivy"))
	check(true)
	write("rollback", []byte("altered"))
	check(false)
}
