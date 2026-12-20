package automation

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/json/v2"
	"encoding/pem"
	"fmt"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/radmike78/scanner/pkg/plan"
)

func TestBuildGate(t *testing.T) {
	t.Run("original", func(t *testing.T) { testGate(t, false) })
	t.Run("recovery", func(t *testing.T) { testGate(t, true) })
}

func testGate(t *testing.T, recovery bool) {
	root := t.TempDir()
	if os.Chmod(root, 0700) != nil {
		t.Fatal("mode")
	}
	for _, name := range []string{"source", "control", "progress", "decisions"} {
		if os.Mkdir(filepath.Join(root, name), 0700) != nil {
			t.Fatal("directory")
		}
	}
	put := func(name string, b []byte) string {
		t.Helper()
		if e := os.WriteFile(filepath.Join(root, name), b, 0600); e != nil {
			t.Fatal(e)
		}
		return digest(b)
	}
	key := func() (ed25519.PrivateKey, []byte) {
		pub, k, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		raw, _ := x509.MarshalPKIXPublicKey(pub)
		return k, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: raw})
	}
	authority, ap := key()
	priv, pub := key()
	raw, _ := x509.MarshalPKCS8PrivateKey(priv)
	put("control/console.key", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: raw}))
	put("control/authority.pin", []byte(put("source/authority.pem", ap)))
	now := time.Now().Unix()
	p := imagePlan{RecoveryReview: recovery, RuntimeInventory: recovery, Original: "sha256:" + digest(ap), Workload: digest(pub), Link: "test", Schema: "krino.image-lab/v1", Console: put("decisions/console.pem", pub), Tenant: "local", Nonce: digest(pub), Issued: now - 10, Expires: now + 600}
	j := imageJob{Family: "alpine", Platform: "linux/amd64", Action: pythonAction, Inputs: map[string]string{}, Delta: map[string][]string{}, Targets: map[string]string{}}
	files := map[string][]byte{}
	var changes []plan.ChangeSet
	for _, pair := range [][2]string{{"requirements.in", "requests"}, {"requirements.txt", "certifi"}} {
		name, pkg := pair[0], pair[1]
		b := []byte(pkg + "==1.0.0\n")
		pin := put("source/"+name, b)
		files[pin] = b
		j.Inputs[name] = pin
		file := plan.SourceInput{Name: name, SHA256: pin}
		edit := file.Preview(b, "pypi", pkg, "1.0.0", "1.0.1")
		if edit == nil {
			t.Fatal("preview")
		}
		changes = append(changes, *file.Combine(b, []plan.Edit{*edit}))
		j.Targets["python:"+pkg] = "CVE-2024-39689"
		j.Delta["python:"+pkg] = []string{"1.0.0", "1.0.1"}
	}
	encode := func(v any) []byte {
		b, e := json.Marshal(v)
		if e != nil {
			t.Fatal(e)
		}
		return b
	}
	proposal, _ := plan.CoordinatePython(files, changes)
	j.Inputs["python-plan.json"] = put("source/python-plan.json", encode(proposal))
	job := encode(j)
	p.Jobs = append(p.Jobs, job)
	permit := encode(p)
	put("source/plan.sig", ed25519.Sign(authority, permit))
	o := buildOffer{digest(job), "sha256:" + digest(ap), put("source/plan.json", permit)}
	put("progress/offer.json", encode(o))
	a, b := digest([]byte("a")), digest([]byte("b"))
	view, err := inspectBuild(root, "local", "analyst", a, buildCommand{}, now, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = inspectBuild(root, "other", "analyst", a, buildCommand{}, now, nil); err == nil {
		t.Fatal("cross tenant")
	}
	if view.RecoveryReview != recovery {
		t.Fatal("wrong decision scope")
	}
	current := false
	gate := BuildGate(root, "local", func(_ context.Context, link, original, workload, repair string) bool {
		return current && link == p.Link && original == o.Original && workload == p.Workload && repair == view.Repair
	})
	post := func(role, actor, action, id string, want int) {
		t.Helper()
		req := httptest.NewRequest("POST", "/local/build", bytes.NewReader(encode(buildCommand{action, id, view.Repair})))
		req.Header.Set("X-Local-Role", role)
		req.Header.Set("X-Local-Key", actor)
		res := httptest.NewRecorder()
		gate(res, req)
		if res.Code != want {
			t.Fatalf("%s %s got %d want %d", role, action, res.Code, want)
		}
	}
	post("other", a, "request", view.Identity, 403)
	post("approver", b, "approve", view.Identity, 409)
	post("analyst", a, "request", a, 409)
	post("analyst", a, "request", view.Identity, 409)
	current = true
	post("analyst", a, "request", view.Identity, 204)
	post("analyst", a, "request", view.Identity, 204)
	post("analyst", a, "approve", view.Identity, 409)
	post("approver", a, "approve", view.Identity, 409)
	current = false
	post("approver", b, "approve", view.Identity, 409)
	current = true
	if recovery {
		post("approver", b, "approve", view.Identity, 409)
		post("analyst", a, "approve-recovery", view.Identity, 409)
		post("approver", a, "approve-recovery", view.Identity, 409)
		post("approver", b, "approve-recovery", view.Identity, 204)
		post("approver", b, "approve-recovery", view.Identity, 204)
		rawDecision, e := os.ReadFile(filepath.Join(root, "decisions/approve"))
		if e != nil || !bytes.HasPrefix(rawDecision, []byte("krino-build-v1 approve-recovery ")) {
			t.Fatal("recovery purpose missing")
		}
		p.RecoveryReview = false
		if who, _ := gateDecision(rawDecision, gatePublic(pub), "approve", view.Identity, p, now+1); who != "" {
			t.Fatal("downgrade")
		}
	} else {
		post("approver", b, "approve-recovery", view.Identity, 409)
		post("approver", b, "approve", view.Identity, 204)
	}
	post("approver", a, "approve", view.Identity, 409)
	post("approver", b, "refer", view.Identity, 409)
	if _, e := inspectBuild(root, "local", "analyst", a, buildCommand{"stop", view.Identity, view.Repair}, p.Expires, nil); e == nil {
		t.Fatal("expired")
	}
	post("analyst", a, "stop", view.Identity, 204)
	if v, e := inspectBuild(root, "local", "analyst", a, buildCommand{}, now+1, nil); e != nil || v.State != "Stopped · quarantined" {
		t.Fatal("cancellation")
	}
	put("source/requirements.txt", []byte("changed"))
	post("analyst", a, "request", view.Identity, 409)
	put("source/requirements.txt", files[j.Inputs["requirements.txt"]])
	o.Original = "sha256:" + a
	put("progress/offer.json", encode(o))
	post("analyst", a, "request", view.Identity, 409)
	put("progress/offer.json", []byte(fmt.Sprintf(`{"job":%q}`, o.Job)))
	post("analyst", a, "request", view.Identity, 409)
}
