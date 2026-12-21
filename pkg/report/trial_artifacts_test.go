package report

import (
	"crypto/ed25519"
	"crypto/x509"
	"encoding/base64"
	"encoding/json/v2"
	"encoding/pem"
	"fmt"
	"io"
	"strings"
	"testing"
	"time"
)

func TestArtifactSubjects(t *testing.T) {
	h := strings.Repeat("a", 64)
	p := trialPublisher{Name: "primary.onnx", Artifacts: []trialArtifact{{"primary.onnx", "model", h, 17}, {"side.json", "tokenizer", strings.Repeat("b", 64), 5}}}
	got, err := p.subjects(h)
	if err != nil || len(got) != 2 || got[p.Name] != h {
		t.Fatal(got, err)
	}
	for _, bad := range []trialArtifact{
		{"primary.onnx", "adapter", h, 2}, {"PRIMARY.onnx", "adapter", h, 2}, {"a", "model", h, 2},
		{"a", "invalid", h, 2}, {"a", "index", "bad", 1}, {"../a", "index", h, 1}, {"link.", "index", h, 1},
		{"a", "adapter", h, 0}, {"a", "adapter", h, MaxModelBytes},
	} {
		p.Artifacts[1] = bad
		if _, err := p.subjects(h); err == nil {
			t.Fatalf("accepted %v", bad)
		}
	}
	p.Artifacts = []trialArtifact{}
	if _, err := p.subjects(h); err == nil {
		t.Fatal("empty subject set")
	}
}

func TestTrialArtifactBindings(t *testing.T) {
	newKey := func() (string, ed25519.PrivateKey) {
		pub, secret, err := ed25519.GenerateKey(nil)
		if err != nil {
			t.Fatal(err)
		}
		der, err := x509.MarshalPKIXPublicKey(pub)
		if err != nil {
			t.Fatal(err)
		}
		return string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})), secret
	}
	encoded := func(x any) []byte {
		b, err := json.Marshal(x)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	publisher, pk := newKey()
	observer, sk := newKey()
	now := time.Now().UTC()
	model, aux := contextHash([]byte("a")), contextHash([]byte("bb"))
	pub := trialPublisher{Name: "weights.gguf", Public: publisher, Builder: "https://builder.invalid/review",
		Artifacts: []trialArtifact{{"weights.gguf", "model", model, 1}, {"vocab.json", "tokenizer", aux, 2}}}
	plan := trialPlan{Schema: "krino.trial-plan/v1", Basis: "lab", Workload: "search", Model: model, Suite: strings.Repeat("c", 64),
		Publisher: &pub, Public: observer, Issued: now.Add(-time.Hour), Expires: now.Add(time.Hour), MaxMemory: 3, MaxLatency: 20,
		Cases: []trialCase{{"q", "inference", "correct"}}}
	zero, one := 0, 1
	first, second := artifactReading{"weights.gguf", model, 1}, artifactReading{"vocab.json", aux, 2}
	good := func() *artifactObservation {
		return &artifactObservation{Complete: true, Unlisted: &zero, Measured: now, Files: []artifactReading{first, second}}
	}
	run := trialReceipt{Schema: "krino.trial-observations/v1", Model: model, Suite: plan.Suite, Observed: now, Memory: 1,
		Results: []trialObservation{{"q", "correct", 10}}, Inventory: good()}
	subj := func(name, digest string) string {
		return fmt.Sprintf(`{"name":"%s","digest":{"sha256":"%s"}}`, name, digest)
	}
	main, extra := subj(pub.Name, model), subj("vocab.json", aux)
	seal := func(subjects string) {
		body := fmt.Sprintf(`{"_type":"https://in-toto.io/Statement/v1","predicateType":"https://slsa.dev/provenance/v1","subject":[%s],"predicate":{"buildDefinition":{"buildType":"https://example.invalid/train","externalParameters":{}},"runDetails":{"builder":{"id":"%s"}}}}`, subjects, pub.Builder)
		msg := fmt.Sprintf("DSSEv1 %d %s %d %s", len(modelType), modelType, len(body), body)
		run.Envelope = encoded(map[string]any{"payloadType": modelType, "payload": []byte(body), "signatures": []map[string]any{{"sig": ed25519.Sign(pk, []byte(msg))}}})
		pub.Statement = contextHash([]byte(body))
	}
	wantLoad := ""
	review := func(want string) {
		t.Helper()
		policy := encoded(plan)
		run.Plan = contextHash(policy)
		if run.Inventory != nil && run.Inventory.Plan == "" {
			run.Inventory.Plan = run.Plan
		}
		receipt := encoded(run)
		sig := base64.StdEncoding.EncodeToString(ed25519.Sign(sk, receipt))
		got, err := ReviewTrial(policy, receipt, []byte(sig), run.Plan, now)
		if want == "reject" {
			if err == nil || got != nil {
				t.Fatal("accepted invalid bundle")
			}
			return
		}
		if err != nil || got.Artifacts == nil || got.Artifacts.State != want || got.Behavior != "matched" || got.Publisher == nil || got.Publisher.Signer == got.Observer {
			t.Fatal(want, err, got)
		}
		if wantLoad != "" && (got.Load == nil || got.Load.State != wantLoad) {
			t.Fatal(got.Load)
		}
		if strings.Contains(string(encoded(got)), "BEGIN PUBLIC KEY") {
			t.Fatal("unexpected key material")
		}
	}
	for _, subjects := range []string{main, main + "," + main, extra + "," + extra, extra + "," + main + "," + main, main + "," + subj("vocab.json", model)} {
		seal(subjects)
		run.Inventory = good()
		review("reject")
	}
	seal(extra + "," + main)
	run.Inventory = good()
	run.Inventory.Plan = aux
	review("reject")
	run.Inventory = good()
	run.Inventory.Measured = now.Add(time.Second)
	review("reject")
	run.Inventory = good()
	review("matched")
	run.Inventory = nil
	review("incomplete")
	run.Inventory = good()
	run.Inventory.Files = run.Inventory.Files[:1]
	review("incomplete")
	run.Inventory = good()
	run.Inventory.Complete = false
	review("incomplete")
	run.Inventory = good()
	run.Inventory.Unlisted = &one
	review("mismatch")
	run.Inventory = good()
	run.Inventory.Files[0].Size = 5
	review("mismatch")
	run.Inventory = good()
	run.Inventory.Files[1].SHA256 = model
	review("mismatch")
	run.Inventory = good()
	run.Inventory.Files[1] = first
	review("reject")
	run.Inventory = good()
	run.Inventory.Files[1].Name = "other"
	review("reject")
	run.Inventory = good()
	run.Inventory.Unlisted = nil
	review("reject")
	run.Inventory = good()
	loader, lk := newKey()
	plan.Loader = loader
	plan.Runtime = &trialRuntime{Image: model, Engine: "triton", Version: "1.2", Accelerator: "cpu"}
	plan.Deployment = &DeploymentScope{Cluster: "lab", Reader: model, Namespace: "dev", Pod: "service", UID: "pod-01", Container: "server", Repository: "lab/server", Image: model}
	run.Deployment = plan.Deployment
	run.Runtime = plan.Runtime
	review("reject")
	load := func(k ed25519.PrivateKey, d string) {
		run.Inventory = good()
		obs := good()
		obs.Plan = contextHash(encoded(plan))
		obs.Files[0].SHA256 = d
		raw := encoded(loadRecord{"krino.loader/v1", *run.Deployment, *run.Runtime, *obs})
		run.Load = &loadEnvelope{raw, ed25519.Sign(k, raw)}
	}
	load(lk, model)
	wantLoad = "matched"
	review("matched")
	load(lk, aux)
	wantLoad = "mismatch"
	review("matched")
	run.Load.Payload[0] ^= 1
	review("reject")
	plan.Loader = observer
	load(sk, model)
	review("reject")
	plan.Loader = ""
	wantLoad = ""
	plan.Deployment = nil
	plan.Runtime = nil
	run.Runtime = nil
	run.Deployment = nil
	run.Load = nil
	run.Inventory = good()
	pub.Artifacts[1].Name = "adapter.pt"
	pub.Artifacts[1].Role = "adapter"
	seal(main + "," + subj("adapter.pt", aux))
	run.Inventory.Files[1].Name = "adapter.pt"
	review("review")
	pub.Artifacts = nil
	review("reject")
	seal(main)
	run.Inventory = good()
	review("reject")
}

func TestMeasureModelRead(t *testing.T) {
	read := func(r io.Reader) error { _, err := io.Copy(io.Discard, r); return err }
	for _, v := range []string{"a", "ab", "abc"} {
		d, e := MeasureModelRead("m", 2, strings.NewReader(v), read)
		if (e == nil) != (v == "ab") || (e == nil && d != contextHash([]byte(v))) {
			t.Fatal(v, d, e)
		}
	}
	if _, err := MeasureModelRead("m", 2, strings.NewReader("ab"), func(io.Reader) error { return nil }); err == nil {
		t.Fatal("no read")
	}
}
