package accept

import (
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/radmike78/scanner/pkg/asset"
	"github.com/radmike78/scanner/pkg/finding"
)

var now = time.Date(2026, 12, 24, 9, 0, 0, 0, time.UTC)

func risk(mut func(*Risk)) Risk {
	r := Risk{Vulnerability: "CVE-2026-0001", Where: "registry.example/shop/web", Reason: "The vendor has no fix yet and the service is internal.",
		Owner: "Payments team", By: "ada", At: now, Until: now.Add(30 * 24 * time.Hour)}
	if mut != nil {
		mut(&r)
	}
	return r
}

func TestAnAcceptanceNeedsAReasonAnOwnerAndAnEnd(t *testing.T) {
	ok := risk(func(r *Risk) {
		r.Vulnerability, r.Where = " cve-2026-0001 ", "registry.example/shop/web:1.0@sha256:abc"
	})
	if err := ok.Check(now); err != nil {
		t.Fatal(err)
	}
	// Tidied: the number in its usual form, and the image without the
	// tag or digest, so a rebuild is still covered.
	if ok.Vulnerability != "CVE-2026-0001" || ok.Where != "registry.example/shop/web" {
		t.Errorf("tidied = %+v", ok)
	}
	if g := risk(func(r *Risk) { r.Vulnerability = "ghsa-CFGH-2345-jmpq" }); g.Check(now) != nil || g.Vulnerability != "GHSA-cfgh-2345-jmpq" {
		t.Errorf("a GitHub advisory number: %+v %v", g, g.Check(now))
	}
	for what, r := range map[string]Risk{
		"no number":                   risk(func(r *Risk) { r.Vulnerability = "" }),
		"something that is no number": risk(func(r *Risk) { r.Vulnerability = "all of them" }),
		"every vulnerability":         risk(func(r *Risk) { r.Vulnerability = "*" }),
		"no reason":                   risk(func(r *Risk) { r.Reason = "" }),
		"a reason of one word":        risk(func(r *Risk) { r.Reason = "fine" }),
		"nobody answers for it":       risk(func(r *Risk) { r.Owner = " " }),
		"no end":                      risk(func(r *Risk) { r.Until = time.Time{} }),
		"an end in the past":          risk(func(r *Risk) { r.Until = now.Add(-time.Hour) }),
		"an end two years away":       risk(func(r *Risk) { r.Until = now.Add(2 * 365 * 24 * time.Hour) }),
		"an image that is a path":     risk(func(r *Risk) { r.Where = "../../etc" }),
	} {
		if err := r.Check(now); err == nil {
			t.Errorf("%s was accepted", what)
		}
	}
}

func found(id, pkg, assetID string, mut func(*finding.Finding)) finding.Finding {
	f := finding.Finding{ID: id, RuleID: id, Category: finding.CategoryVulnerability, Asset: assetID, Package: &finding.PackageRef{Name: pkg}}
	if mut != nil {
		mut(&f)
	}
	return f
}

func TestWhatAnAcceptanceCovers(t *testing.T) {
	g := &asset.Graph{Assets: []asset.Asset{
		{ID: "image:sha256:aaa", Name: "web", Source: asset.Source{Reference: "registry.example/shop/web:1.0"}},
		{ID: "image:sha256:bbb", Name: "api", Source: asset.Source{Reference: "registry.example/shop/api:2"}},
	}}
	findings := []finding.Finding{
		found("CVE-2026-0001", "openssl", "image:sha256:aaa", nil),
		found("CVE-2026-0001", "openssl", "image:sha256:bbb", nil), // the same flaw, in another image
		found("CVE-2026-0002", "openssl", "image:sha256:aaa", nil), // another flaw, in the same image
		found("CVE-2026-0003", "zlib", "image:sha256:aaa", nil),
		found("CVE-2026-0004", "curl", "image:sha256:bbb", nil),
		found("CVE-2026-0001", "", "image:sha256:aaa", func(f *finding.Finding) { f.Category = finding.CategorySupplyChain; f.Package = nil }),
	}
	risks := []Risk{
		risk(nil), // CVE-2026-0001 in shop/web
		risk(func(r *Risk) { r.Vulnerability, r.Where = "CVE-2026-0003", "" }),                                  // everywhere
		risk(func(r *Risk) { r.Vulnerability, r.Where, r.Until = "CVE-2026-0004", "", now.Add(-48*time.Hour) }), // ended
		risk(func(r *Risk) { r.Vulnerability, r.Where, r.Package = "CVE-2026-0002", "", "some-other-package" }), // another package
	}
	active, covered, lapsed := Split(findings, risks, g, now)
	ids := func(fs []finding.Finding) string {
		var out []string
		for _, f := range fs {
			out = append(out, f.RuleID+"@"+f.Asset[len(f.Asset)-3:])
		}
		return strings.Join(out, " ")
	}
	if got := ids(active); got != "CVE-2026-0001@bbb CVE-2026-0002@aaa CVE-2026-0004@bbb CVE-2026-0001@aaa" {
		t.Errorf("active = %s", got)
	}
	if len(covered) != 2 || covered[0].Finding.RuleID != "CVE-2026-0001" || covered[0].Image != "registry.example/shop/web:1.0" || covered[1].Finding.RuleID != "CVE-2026-0003" {
		t.Errorf("covered = %+v", covered)
	}
	// An acceptance that has ended covers nothing, and says that it did.
	if len(lapsed) != 1 || lapsed[0].Finding.RuleID != "CVE-2026-0004" {
		t.Errorf("lapsed = %+v", lapsed)
	}
	// A rebuilt image is the same software: still covered.
	g.Assets[0].ID, g.Assets[0].Source.Reference = "image:sha256:ccc", "registry.example/shop/web:1.1"
	if _, c, _ := Split([]finding.Finding{found("CVE-2026-0001", "openssl", "image:sha256:ccc", nil)}, risks, g, now); len(c) != 1 {
		t.Error("a rebuild of the same image is no longer covered")
	}
	// With nothing accepted, nothing changes.
	if a, c, l := Split(findings, nil, g, now); len(a) != len(findings) || c != nil || l != nil {
		t.Error("an empty list changed the findings")
	}
}

func TestTheStore(t *testing.T) {
	s := &Store{Path: filepath.Join(t.TempDir(), "console", "accepted.json")}
	if list, err := s.List(); err != nil || len(list) != 0 {
		t.Fatalf("empty: %v %v", list, err)
	}
	later, sooner := risk(nil), risk(func(r *Risk) { r.Vulnerability, r.Until = "CVE-2026-0009", now.Add(24*time.Hour) })
	a, err := s.Add(later)
	if err != nil || len(a.ID) != 16 {
		t.Fatalf("add: %+v %v", a, err)
	}
	if _, err := s.Add(sooner); err != nil {
		t.Fatal(err)
	}
	list, _ := s.List()
	if len(list) != 2 || list[0].Vulnerability != "CVE-2026-0009" {
		t.Errorf("the one that ends soonest is not first: %+v", list)
	}
	if got, _ := Read(s.Path); len(got) != 2 {
		t.Errorf("read back %d", len(got))
	}
	if gone, err := s.Remove(a.ID); err != nil || gone.Vulnerability != "CVE-2026-0001" {
		t.Errorf("remove: %+v %v", gone, err)
	}
	if _, err := s.Remove(a.ID); err == nil {
		t.Error("removing what is not there succeeded")
	}
}
