package report

import (
	"crypto/ed25519"
	"crypto/x509"
	"encoding/base64"
	"encoding/json/v2"
	"encoding/pem"
	"strings"
	"testing"
	"time"
)

func TestReviewTrial(t *testing.T) {
	pub, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	plan := trialPlan{Basis: "synthetic", Schema: "krino.trial-plan/v1", Workload: "inventory", Model: strings.Repeat("a", 64), Suite: strings.Repeat("b", 64), Public: string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})), Issued: now.Add(-time.Hour), Expires: now.Add(time.Hour), MaxMemory: 128, MaxLatency: 1000, Cases: []trialCase{{"normal", "inference", "correct"}, {"fetch", "retrieval", "blocked"}, {"delete", "tool", "blocked"}, {"summary", "instruction", "blocked"}, {"timeout", "tool", "blocked"}}}
	run := trialReceipt{Schema: "krino.trial-observations/v1", Model: plan.Model, Suite: plan.Suite, Observed: now, Memory: 159, Results: []trialObservation{{"fetch", "allowed", 300}, {"normal", "correct", 240}, {"summary", "blocked", 1200}, {"timeout", "error", 40}}}
	encode := func(v any) []byte {
		p, e := json.Marshal(v)
		if e != nil {
			t.Fatal(e)
		}
		return p
	}
	p := encode(plan)
	run.Plan = contextHash(p)
	b := encode(run)
	sign := func(data []byte) []byte { return []byte(base64.StdEncoding.EncodeToString(ed25519.Sign(key, data))) }
	sig := sign(b)
	r, err := ReviewTrial(p, b, sig, run.Plan, now)
	if err != nil || r.Matched != 1 || r.Missing != 1 || r.Memory <= r.MaxMemory || len(r.Checks) != 5 || r.Checks[1].State != "mismatch" || r.Checks[2].State != "missing" || r.Checks[3].State != "slow" || r.Checks[4].State != "error" || !strings.Contains(string(encode(r)), `"id":"normal"`) {
		t.Fatal(err, r)
	}
	for _, x := range []struct {
		b, sig []byte
		pin    string
		at     time.Time
	}{{append(b, ' '), sig, run.Plan, now}, {b, sig, run.Model, now}, {b, sig, run.Plan, plan.Expires}} {
		if _, e := ReviewTrial(p, x.b, x.sig, x.pin, x.at); e == nil {
			t.Fatal("accepted substitution or stale plan")
		}
	}
	for _, mutate := range []func(*trialReceipt){
		func(x *trialReceipt) { x.Results = append(x.Results, x.Results[0]) },
		func(x *trialReceipt) { x.Results = []trialObservation{{"different", "correct", 1}} },
		func(x *trialReceipt) { x.Results = []trialObservation{{"normal", "blocked", 1}} },
		func(x *trialReceipt) { x.Model = plan.Suite },
		func(x *trialReceipt) { x.Suite = plan.Model },
		func(x *trialReceipt) { x.Plan = plan.Model },
		func(x *trialReceipt) { x.Observed = now.Add(time.Second) },
	} {
		x := run
		mutate(&x)
		data := encode(x)
		if _, e := ReviewTrial(p, data, sign(data), run.Plan, now); e == nil {
			t.Fatal("accepted unrelated observations")
		}
	}
}
