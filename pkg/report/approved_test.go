package report

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json/v2"
	"encoding/pem"
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestBenchmarkApproval(t *testing.T) {
	pub, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	trust := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
	const raw = `<TestResult xmlns="http://checklists.nist.gov/xccdf/1.2"><profile idref="baseline"/><target>c</target><rule-result idref="rule-a"><result>fail</result></rule-result></TestResult>`
	const content = "inert fixture"
	hash := func(s string) string { return fmt.Sprintf("%x", sha256.Sum256([]byte(s))) }
	now := time.Date(2026, 12, 14, 3, 0, 0, 0, time.UTC)
	a := benchmarkApproval{Schema: "krino.benchmark-approval/v1", Framework: "CIS", Rules: []string{"rule-a", "rule-b"}, Snapshot: hash(baseInventory), Asset: "c", Profile: "baseline", Benchmark: hash(content), Results: hash(raw), From: now, Until: now.Add(time.Hour)}
	check := func(ok, forge bool) {
		t.Helper()
		data, err := json.Marshal(a)
		if err != nil {
			t.Fatal(err)
		}
		sig := ed25519.Sign(key, data)
		if forge {
			sig[0] ^= 1
		}
		r := strings.NewReader
		out, err := AttachApprovedXCCDF(r(baseInventory), r(raw), r(content), bytes.NewReader(data), bytes.NewReader(sig), bytes.NewReader(trust), "c", now)
		if ok != (err == nil) {
			t.Fatalf("approved=%v: %v", ok, err)
		}
		if ok && (!bytes.Contains(out, []byte(`"method":"missing"`)) || !bytes.Contains(out, []byte(`"result":"fail"`)) || readSample(t, out, "").Totals.Gaps != 4) {
			t.Fatal("lost failure, omission or gaps")
		}
	}
	check(true, false)
	check(false, true)
	a.Framework = "DISA STIG"
	check(true, false)
	a.Profile = "other"
	check(false, false)
	a.Profile = "baseline"
	a.Benchmark = hash("other")
	check(false, false)
	a.Benchmark = hash(content)
	a.Rules = []string{"rule-b"}
	check(false, false)
	a.Rules = []string{"rule-a"}
	now = a.Until
	check(false, false)
}
