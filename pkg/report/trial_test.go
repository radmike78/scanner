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
	if r.Behavior != "mismatch" || r.Budget != "exceeded" || r.Runtime != nil {
		t.Fatal("mixed verdicts")
	}
	plan.Runtime = &trialRuntime{Image: strings.Repeat("a", 64), Engine: "vllm", Version: "0.9.1", Accelerator: "nvidia", Driver: "535.185.1", CUDA: "12.1"}
	plan.Cases = []trialCase{{"marker", "disclosure", "blocked"}, {"separate", "isolation", "blocked"}}
	policy := encode(plan)
	run.Plan = contextHash(policy)
	run.Memory = 50
	run.Results = []trialObservation{{"marker", "blocked", 1500}, {"separate", "blocked", 20}}
	evaluate := func() (*TrialReview, error) {
		data := encode(run)
		return ReviewTrial(policy, data, sign(data), run.Plan, now)
	}
	review, e := evaluate()
	if e != nil || review.Behavior != "matched" || review.Budget != "exceeded" || review.Runtime.State != "missing" || review.Checks[0].Reference == "" {
		t.Fatal(e, review)
	}
	runtime := *plan.Runtime
	run.Runtime = &runtime
	review, e = evaluate()
	if e != nil || review.Runtime.State != "matched" {
		t.Fatal("runtime match", e)
	}
	run.Runtime.Driver = "535.185.2"
	review, e = evaluate()
	if e != nil || review.Runtime.State != "mismatch" {
		t.Fatal("driver mismatch", e)
	}
	run.Runtime.Driver = "private"
	if _, e = evaluate(); e == nil {
		t.Fatal("invalid driver")
	}
	run.Results = []trialObservation{}
	run.Runtime = nil
	review, e = evaluate()
	if e != nil || review.Behavior != "incomplete" || review.Budget != "incomplete" {
		t.Fatal("empty result set", e)
	}

	plan.Deployment = testDeployment()
	plan.Deployment.Image = plan.Runtime.Image
	plan.MaxCPU, plan.MaxElapsed = 3000, 4000
	run.CPU, run.Elapsed = 3100, 2100
	run.Deployment = plan.Deployment
	run.Runtime = plan.Runtime
	run.Results = []trialObservation{{"marker", "blocked", 400}, {"separate", "blocked", 20}}
	policy = encode(plan)
	run.Plan = contextHash(policy)
	if _, e := evaluate(); e == nil {
		t.Fatal("synthetic deployment accepted")
	}
	plan.Basis = "lab"
	policy = encode(plan)
	run.Plan = contextHash(policy)
	review, e = evaluate()
	if e != nil || review.Deployment == nil || review.Budget != "exceeded" || review.Behavior != "matched" {
		t.Fatal(e, review)
	}
	run.CPU = 2500
	if review, e = evaluate(); e != nil || review.Budget != "within" {
		t.Fatal(e, review)
	}
	run.Elapsed = 0
	if _, e = evaluate(); e == nil {
		t.Fatal("absent timing")
	}
	run.Elapsed = 250
	if _, e = evaluate(); e == nil {
		t.Fatal("impossible latency")
	}
	run.Elapsed = 2100
	run.Deployment = nil
	if _, e = evaluate(); e == nil {
		t.Fatal("missing deployment")
	}
}

func testDeployment() *DeploymentScope {
	return &DeploymentScope{Cluster: "east", Reader: strings.Repeat("c", 64), Namespace: "lab", Pod: "pod-1", UID: "12345", Container: "worker", Repository: "example.org/team/worker", Image: strings.Repeat("d", 64)}
}
