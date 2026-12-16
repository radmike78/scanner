package automation

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json/v2"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/radmike78/scanner/internal/fileguard"
)

func TestQualification(t *testing.T) {
	d := packageState(t, strings.Repeat("c", 64), strings.Repeat("d", 64), "guest")
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	put := func(n string, b []byte) string { must(os.WriteFile(filepath.Join(d, n), b, 0600)); return digest(b) }
	encode := func(x any) []byte { b, err := json.Marshal(x); must(err); return b }
	type obj = map[string]any
	sign := func(n string, b []byte) string {
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		must(err)
		der, err := x509.MarshalPKIXPublicKey(&k.PublicKey)
		must(err)
		put(n+".pub", pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
		hint := sha256.Sum256(der)
		h := sha256.Sum256(b)
		sig, err := ecdsa.SignASN1(rand.Reader, k, h[:])
		must(err)
		put(n+".bundle", encode(obj{"mediaType": "application/vnd.dev.sigstore.bundle.v0.3+json", "verificationMaterial": obj{"publicKey": obj{"hint": hint[:]}},
			"messageSignature": obj{"messageDigest": obj{"algorithm": "SHA2_256", "digest": h[:]}, "signature": sig}}))
		put(n+".json", b)
		return digest(der)
	}
	root, err := fileguard.LocalRoot(d, true)
	must(err)
	start := time.Now().UTC()
	i, a, raw, err := authorize(root, start)
	must(err)
	must(root.Close())
	tr := approvedTrial(i, a)
	p := testPolicy{Schema: "krino.qualification/v1", Tenant: i.Tenant, Target: i.Target, Application: "data", Executor: "worker", Assessor: "checker", Permit: digest(raw), Regression: 10}
	for _, name := range categories {
		p.Tests = append(p.Tests, contract{name, strings.ReplaceAll(name, "_", "-"), "ok", 200})
	}
	p.Vendor = put("vendor.json", encode(vendorDecision{tr.Advisory, tr.Reference, a.Plan.Scope, tr.Component, tr.Installed, tr.Candidate, tr.Fix, "fixed", start.Add(-time.Hour), start.Add(time.Hour)}))
	pub, k, err := ed25519.GenerateKey(nil)
	must(err)
	der, err := x509.MarshalPKIXPublicKey(pub)
	must(err)
	put("scan.pem", pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
	p.Coverage = put("scan-coverage.json", encode(obj{"schema": "krino.coverage/v1", "producer_key_sha256": digest(der), "valid_from": start.Add(-time.Hour), "expires_at": start.Add(time.Hour), "max_age_seconds": 3600, "assets": []obj{{"id": "sandbox", "kind": "host", "application": "data", "engines": []obj{{"engine": "inventory", "version": "1", "feed": "fixture"}}}}}))
	e := evaluation{Schema: "krino.validation/v1", Assessor: p.Assessor, Phases: map[string]stageRecord{}, Expires: start.Add(time.Hour)}
	var boots [3]*boot
	for n, name := range phaseNames {
		ver, state := tr.Installed, "affected"
		if n == 1 {
			ver, state = tr.Candidate, "fixed"
		}
		s := stageRecord{Boot: fmt.Sprintf("f0000000-0000-4000-8000-00000000000%d", n), Tests: map[string]measurement{}}
		s.Inventory = put(name+".inventory", []byte(tr.Component+" "+ver+" ii"))
		s.Configuration = put(name+".configuration", []byte("policy"))
		s.Controls = put(name+".controls", []byte("control"))
		s.SBOM = put(name+".syft.json", encode(obj{"schema": obj{"version": "16.1.13"}, "descriptor": obj{"name": "syft", "version": "1.57.2"}, "artifacts": []obj{{"name": tr.Component, "version": ver, "type": "deb", "metadata": obj{"architecture": "amd64"}}}}))
		boots[n] = &boot{ID: s.Boot, Seconds: 5, Stage: "passed", Before: &guestInventory{s.Inventory, digest(nil), s.Configuration, 1}}
		for _, c := range p.Tests {
			s.Tests[c.Name] = measurement{c.Expected, "passed", 100}
		}
		original := []byte(name + " test claim")
		h := put("report-"+digest(original), original)
		snapshot := encode(obj{"schema": "krino.snapshot/v1", "captured_at": time.Now().UTC(), "assets": []obj{{"id": "sandbox", "kind": "host", "application": "data", "expected": []string{"inventory"}, "runs": []obj{{"engine": "inventory", "version": "1", "feed": "fixture", "status": "complete", "source_sha256": h, "observations": []obj{{"advisory": tr.Advisory, "component": tr.Component, "installed": ver, "disposition": state, "package_scope": a.Plan.Scope}}}}}}})
		s.Snapshot = put(name+".snapshot", snapshot)
		put(name+".sig", ed25519.Sign(k, snapshot))
		put(name+".tests.json", encode(obj{"boot": s.Boot, "tests": s.Tests}))
		e.Phases[name] = s
	}
	boots[0].After = boots[1].Before
	boots[0].Transaction = digest([]byte("tx"))
	r := Receipt{tr, &guestResult{boots[0], boots[1], boots[2]}, p.Permit, start, time.Now().UTC(), "guest_rehearsed", guestChecks}
	p.Worker = sign("receipt", encode(r))
	e.Issued = time.Now().UTC()
	e.Receipt = digest(encode(r))
	// Obtain a separate reviewer key before freezing the profile.
	reviewer, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	must(err)
	der, err = x509.MarshalPKIXPublicKey(&reviewer.PublicKey)
	must(err)
	p.Reviewer = digest(der)
	put("qualification.pub", pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
	profile := filepath.Join(t.TempDir(), "profile.json")
	seal := func() {
		must(os.WriteFile(profile, encode(p), 0600))
		e.Policy = digest(encode(p))
		b := encode(e)
		put("qualification.json", b)
		hint := sha256.Sum256(der)
		h := sha256.Sum256(b)
		sig, err := ecdsa.SignASN1(rand.Reader, reviewer, h[:])
		must(err)
		put("qualification.bundle", encode(obj{"mediaType": "application/vnd.dev.sigstore.bundle.v0.3+json", "verificationMaterial": obj{"publicKey": obj{"hint": hint[:]}}, "messageSignature": obj{"messageDigest": obj{"algorithm": "SHA2_256", "digest": h[:]}, "signature": sig}}))
	}
	seal()
	draft, err := PrepareReview(d, profile)
	must(err)
	var unsigned evaluation
	must(json.Unmarshal(draft, &unsigned))
	if unsigned.Receipt != e.Receipt || unsigned.Phases["candidate"].Boot != boots[1].ID {
		t.Fatal("lost phase binding")
	}
	put("qualification.json", draft)
	if _, err := Qualify(d, profile); err == nil {
		t.Fatal("accepted unsigned draft")
	}
	e = unsigned
	seal()
	got, err := Qualify(d, profile)
	must(err)
	if !got.Ready || got.Production || !got.Recovery || got.Classification != "remediated" {
		t.Fatal(got)
	}
	reject := func() {
		t.Helper()
		if q, err := Qualify(d, profile); err == nil && q.Ready {
			t.Fatal("incorrect approval")
		}
	}
	for _, c := range p.Tests {
		old := e.Phases["candidate"].Tests[c.Name]
		e.Phases["candidate"].Tests[c.Name] = measurement{"ok", "skipped", 1}
		seal()
		reject()
		e.Phases["candidate"].Tests[c.Name] = old
	}
	e.Phases["recovery"].Tests["performance"] = measurement{"ok", "passed", 111}
	seal()
	reject()
	e.Phases["recovery"].Tests["performance"] = measurement{"ok", "passed", 110}
	e.Expires = start
	seal()
	reject()
	e.Expires = start.Add(time.Hour)
	p.Assessor = p.Executor
	seal()
	reject()
	p.Assessor = e.Assessor
	seal()
	for _, name := range []string{"permit.sig", "receipt.bundle", "candidate.syft.json", "before.inventory", "recovery.controls", "qualification.json", "scan-coverage.json", "before.sig", "candidate.configuration", "vendor.json"} {
		b, err := os.ReadFile(filepath.Join(d, name))
		must(err)
		put(name, []byte("tampered"))
		reject()
		put(name, b)
	}
}

func TestDispositionComparison(t *testing.T) {
	for _, test := range [][4]string{{"affected", "fixed", "fixed", "remediated"}, {"affected", "affected", "affected", "unresolved"}, {"affected", "affected", "fixed", "disputed"}, {"affected", "not_affected", "not_affected", "not affected"}, {"fixed", "affected", "affected", "newly introduced"}, {"affected", "fixed", "", "unverified"}, {"affected", "affected", "affected", "mitigated"}} {
		q := Qualification{Receipt: Receipt{Trial: &TrialInfo{Advisory: "id", Component: "pkg"}}}
		k := issueKey{"id", "pkg"}
		a, b := observationSet{k: {"a": test[0], "b": test[0]}}, observationSet{k: {"a": test[1]}}
		if test[2] != "" {
			b[k]["b"] = test[2]
		}
		q.classify([3]observationSet{a, b, a}, 2, true, test[3] == "mitigated")
		if q.Classification != test[3] {
			t.Fatal(test, q.Findings)
		}
	}
}

// Compare powered-off disk exports independently of the execution agent.
// Never grants closure. The public regression uses no private inventory.
func TestColdInventory(t *testing.T) {
	d := os.Getenv("KRINO_COLD_DEBIAN")
	if d == "" {
		t.Skip("private pinned Debian before and after exports required")
	}
	root, err := fileguard.LocalRoot(d, true)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := root.Close(); err != nil {
			t.Error(err)
		}
	}()
	q, err := InspectGuest(filepath.Join(d, "lab.json"))
	if err != nil || q.State != "Package update successful" || q.Ready {
		t.Fatal("missing original guest observations")
	}
	g := q.Receipt.Guest
	for i, name := range []string{"debian-before", "debian-after"} {
		b := []*boot{g.Apply, g.Post}[i]
		raw, err := read(root, name+".inventory", 4<<20)
		if err != nil {
			t.Fatal(err)
		}
		sb, err := read(root, name+".syft.json", 16<<20)
		if err != nil {
			t.Fatal(err)
		}
		ver := []string{"1:4.17.4-2+deb13u1", "1:4.17.5-0+deb13u1"}[i]
		versions, err := compareSBOM(raw, sb, b, "deb", "passwd", ver)
		if err != nil {
			t.Fatal(err)
		}
		t.Logf("%s matched %d package versions, passwd %s", name, len(versions), ver)
		if _, err = compareSBOM(raw, sb, []*boot{g.Post, g.Apply}[i], "deb", "passwd", ver); err == nil {
			t.Fatal("swapped phase accepted")
		}
	}
}
