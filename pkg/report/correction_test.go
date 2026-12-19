package report

import (
	"bytes"
	"crypto/ed25519"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/radmike78/scanner/pkg/plan"
)

func reviewedPin(t *testing.T) *placementCase {
	x := placement(t)
	f := &x.p.Findings[0]
	r := &x.d.Findings[0]
	f.Package.Ecosystem = "pypi"
	r.Package = *f.Package
	f.Component = "widget"
	f.Installed = "1.0.0"
	r.Component = f.Component
	r.Installed = f.Installed
	r.Dependency = "direct"
	r.Target = "1.1.0"
	f.Proposal = r.Target
	data := []byte("widget==1.0.0\n# private-content\n")
	src := &plan.SourceInput{Name: "requirements.txt", SHA256: contextHash(data)}
	r.Support = &Support{Method: "update", Until: x.now.Add(24 * time.Hour), Input: src}
	x.b.PreviewSources = map[string][]byte{src.SHA256: data}
	return x
}
func TestSignedCorrection(t *testing.T) {
	x := reviewedPin(t)
	x.d.Seccomp = "unconfined"
	v := []byte(`{"securityContext":{"seccompProfile":{"type":"Unconfined"}}}`)
	x.d.FilterInput = &plan.SourceInput{Name: "values.json", SHA256: contextHash(v)}
	x.b.PreviewSources[x.d.FilterInput.SHA256] = v
	f := x.p.Findings[0]
	f.Advisory = "CVE-2099-90002"
	x.p.Findings = append(x.p.Findings, f)
	r := x.d.Findings[0]
	r.Advisory = f.Advisory
	x.d.Findings = append(x.d.Findings, r)
	x.p.Maintenance = map[string]*Maintenance{f.Asset: {Owner: "app-team", Restart: "service", Recovery: "restore-9", Start: x.now.Add(time.Hour), End: x.now.Add(2 * time.Hour)}}
	if err := x.apply(t, x.d.Scope, x.d.Inventory); err != nil {
		t.Fatal(err)
	}
	c := x.p.Findings[0].Response.Correction
	if c == nil || c.Edit == nil || c.Edit.Candidate != contextHash([]byte("widget==1.1.0\n# private-content\n")) || !strings.Contains(c.Recovery, "restore-9") || !strings.Contains(c.Impact, "service restart") || x.p.Workload.FilterEdit == nil {
		t.Fatal(c)
	}
	if len(x.p.Campaigns) != 1 || len(x.p.Campaigns[0].Advisories) != 2 || x.p.Campaigns[0].Owners[0] != "app-team" || x.p.Campaigns[0].Validation == "" {
		t.Fatal(x.p.Campaigns)
	}
	if strings.Contains(string(fixtureBytes(t, x.p)), "private-content") {
		t.Fatal("source contents leaked")
	}
}
func TestHeldChanges(t *testing.T) {
	for name, mutate := range map[string]func(*placementCase){
		"expired":    func(x *placementCase) { x.now = x.now.Add(time.Second); x.d.Findings[0].Support.Until = x.now },
		"missing":    func(x *placementCase) { x.p.Findings[0].Overlap.Complete = 0 },
		"transitive": func(x *placementCase) { x.d.Findings[0].Dependency = "transitive" },
		"conflict":   func(x *placementCase) { x.p.Findings[0].Proposal = "1.0.7" },
		"unapproved": func(x *placementCase) { x.d.Findings[0].Support = nil; x.b.PreviewSources = nil },
		"other finding": func(x *placementCase) {
			f := x.p.Findings[0]
			f.Advisory = "CVE-2099-90002"
			x.p.Findings = append(x.p.Findings, f)
		},
	} {
		t.Run(name, func(t *testing.T) {
			x := reviewedPin(t)
			mutate(x)
			if err := x.apply(t, x.d.Scope, x.d.Inventory); err != nil {
				t.Fatal(err)
			}
			c := x.p.Findings[0].Response.Correction
			if c.Edit != nil || name != "transitive" && name != "other finding" && c.Target != "" {
				t.Fatal(c)
			}
		})
	}
}
func TestSubstitutedSource(t *testing.T) {
	x := reviewedPin(t)
	x.b.PreviewSources[x.d.Findings[0].Support.Input.SHA256] = []byte("widget==0.9.9")
	if err := x.apply(t, x.d.Scope, x.d.Inventory); err == nil || x.p.Workload != nil {
		t.Fatal("unbound file accepted")
	}
}

func TestNewAdvisoryWithoutTemplate(t *testing.T) {
	x := reviewedPin(t)
	f := &x.p.Findings[0]
	f.Evidence[0].Context.Advisory.CWE = "CWE-89"
	f.Intelligence = investigate(*f)
	x.d.Findings = nil
	x.b.PreviewSources = nil
	if err := x.apply(t, x.d.Scope, x.d.Inventory); err != nil {
		t.Fatal(err)
	}
	c := f.Response.Correction
	if c.Target != "" || c.Edit != nil || !strings.Contains(c.Protect, "database account") || !strings.Contains(c.Test, "pip check") || !strings.Contains(c.Test, "parameterized queries") {
		t.Fatal(c)
	}
	if a, b := protection(f, Record{CWEs: []string{"CWE-918"}}); a != "" || b != "" {
		t.Fatal("conflicting classes")
	}
}
func TestBackportPreservesStream(t *testing.T) {
	x := placement(t)
	r := &x.d.Findings[0]
	r.Status = "fixed"
	r.Basis = "vendor_backport"
	r.Source = "libsource"
	r.SourceVersion = "1.0+deb13u1"
	r.Function = ""
	if err := x.apply(t, x.d.Scope, x.d.Inventory); err != nil {
		t.Fatal(err)
	}
	c := x.p.Findings[0].Response.Correction
	if c.Edit != nil || c.Target != "" || !strings.Contains(c.Change, "Keep the reviewed build") || !strings.Contains(c.Basis, r.SourceVersion) {
		t.Fatal(c)
	}
}

// An optional live-publisher sample outside the historical advice catalog.
// The input observation and signature are local regression controls.
func TestPublicUntemplatedRepair(t *testing.T) {
	path := os.Getenv("KRINO_UNTEMPLATED_TEST")
	if path == "" {
		t.Skip("no newly staged public sample")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	k := newSignedFixture(t)
	now := time.Now().UTC()
	idx, err := VerifyResearch(bytes.NewReader(raw), bytes.NewReader(ed25519.Sign(k.private, raw)), bytes.NewReader(k.public), contextHash(raw), now)
	if err != nil {
		t.Fatal(err)
	}
	f := Instance{Identity: Identity{Advisory: "CVE-2024-47081", Component: "python:requests:2.32.3", Installed: "2.32.3"}, Proposal: "2.32.4", Overlap: Overlap{Expected: 1}}
	f.Risk = Rank(f)
	f.Intelligence = investigate(f)
	until := now.Add(time.Hour)
	p := Portfolio{workerUntil: &until, Captured: now, Findings: []Instance{f}}
	p.AttachResearch(idx, now)
	p.ExplainAt(now)
	r := p.Findings[0].Response
	if m := r.PackageMatch; m == nil || m.State != "listed affected" || m.Boundary != "2.32.4" || r.Explanation.Advice != nil || r.Correction.Target != "" || r.Correction.Edit != nil || !strings.Contains(r.Correction.Test, "pip check") {
		t.Fatalf("match=%+v correction=%+v", m, r.Correction)
	}
	t.Logf("%s %+v %+v", f.Advisory, *r.PackageMatch, *r.Correction)
}

func TestIncompatibleReviews(t *testing.T) {
	x := reviewedPin(t)
	f, r := x.p.Findings[0], x.d.Findings[0]
	f.Advisory = "CVE-2099-90002"
	r.Advisory = f.Advisory
	r.Target = "1.3.0"
	f.Proposal = r.Target
	x.d.Findings = append(x.d.Findings, r)
	x.p.Findings = append(x.p.Findings, f)
	if err := x.apply(t, x.d.Scope, x.d.Inventory); err != nil {
		t.Fatal(err)
	}
	for _, item := range x.p.Findings {
		o := item.Response
		if o.Hold == "" || o.Correction.Edit != nil || o.Correction.Target != "" || o.Review.Target == "" {
			t.Fatal(o)
		}
	}
}

func TestPreviewDeadline(t *testing.T) {
	for _, kind := range []string{"support", "research", "worker"} {
		t.Run(kind, func(t *testing.T) {
			x := reviewedPin(t)
			early := x.now.Add(10 * time.Second)
			switch kind {
			case "support":
				x.d.Findings[0].Support.Until = early
			case "research":
				x.p.Research = &Research{Expires: early}
			case "worker":
				x.p.workerUntil = &early
			}
			if err := x.apply(t, x.d.Scope, x.d.Inventory); err != nil {
				t.Fatal(err)
			}
			if !x.p.Workload.Until.Equal(early) || x.p.Findings[0].Response.Correction.Edit == nil {
				t.Fatal("preview must retire with first expiring evidence")
			}
		})
	}
}

func TestFileRepair(t *testing.T) {
	for _, hold := range []bool{true, false} {
		x := reviewedPin(t)
		data := []byte("widget==1.0.0\nother==1.0.0\n")
		pin := contextHash(data)
		x.d.Findings[0].Support.Input.SHA256 = pin
		x.b.PreviewSources = map[string][]byte{pin: data}
		f, r := x.p.Findings[0], x.d.Findings[0]
		f.Component = "other"
		r.Component = f.Component
		if hold {
			f.Overlap.Complete = 0
		}
		x.p.Findings = append(x.p.Findings, f)
		x.d.Findings = append(x.d.Findings, r)
		if err := x.apply(t, x.d.Scope, x.d.Inventory); err != nil {
			t.Fatal(err)
		}
		if len(x.p.Workload.Files) != 1 {
			t.Fatal(x.p.Workload.Files)
		}
		g := x.p.Workload.Files[0]
		if len(g.Campaigns) != 2 || len(g.Advisories) != 1 || (g.Candidate == nil) != hold || (g.Hold != "") != hold {
			t.Fatal(g)
		}
		if !hold && g.Candidate.Candidate != contextHash([]byte("widget==1.1.0\nother==1.1.0\n")) {
			t.Fatal("incorrect combined file")
		}
	}
}

func TestCoordinatedSourceReview(t *testing.T) {
	for _, hold := range []bool{true, false} {
		x := reviewedPin(t)
		f, r := x.p.Findings[0], x.d.Findings[0]
		f.Component = "other"
		r.Component = f.Component
		data := []byte("other==1.0.0\n")
		if hold {
			data = append(data, []byte("Widget==1.0.0\n")...)
		}
		src := &plan.SourceInput{Name: "requirements.in", SHA256: contextHash(data)}
		r.Support = &Support{Input: src, Method: "update", Until: x.now.Add(time.Hour)}
		x.b.PreviewSources[src.SHA256] = data
		x.d.Findings = append(x.d.Findings, r)
		x.p.Findings = append(x.p.Findings, f)
		if err := x.apply(t, x.d.Scope, x.d.Inventory); err != nil {
			t.Fatal(err)
		}
		w := x.p.Workload
		if len(w.Files) != 2 || (w.PythonHold != "") != hold || (w.Python == nil) != hold {
			t.Fatal(w.Files, w.PythonHold)
		}
		if (w.RepairDigest == "") != hold {
			t.Fatal("unexpected repair digest", w.RepairDigest)
		}
		if !hold && (len(w.Python.Files) != 2 || len(w.Python.Direct) != 2) {
			t.Fatal(w.Python)
		}
	}
}
