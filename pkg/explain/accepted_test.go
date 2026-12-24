package explain

import (
	"bytes"
	"strings"
	"testing"
	"time"

	risks "github.com/radmike78/scanner/pkg/accept"
	"github.com/radmike78/scanner/pkg/asset"
	"github.com/radmike78/scanner/pkg/finding"
	"github.com/radmike78/scanner/pkg/plan"
)

// An accepted risk is left out of the plan and the counts, and is not
// hidden: the report lists it with who decided, why and until when.
func TestAcceptedRisksAreListedNotCounted(t *testing.T) {
	g := &asset.Graph{Assets: []asset.Asset{{ID: img, Kind: asset.KindContainerImage, Name: "registry.example/shop/web:1.0",
		Source: asset.Source{Reference: "registry.example/shop/web:1.0"}, Platform: asset.Platform{OS: "linux", Distro: "rhel", DistroVersion: "9.4"}}}}
	all := []finding.Finding{
		vuln("CVE-2026-0001", "openssl-libs", "3.0.7-1.el9", "3.0.7-9.el9", urgent),
		vuln("CVE-2026-0002", "zlib", "1.2.11-1.el9", "1.2.11-5.el9", nil),
		vuln("CVE-2026-0003", "curl", "7.76.1-1.el9", "7.76.1-9.el9", nil),
	}
	list := []risks.Risk{
		{Vulnerability: "CVE-2026-0001", Reason: "The fix breaks the payment terminal driver. A firewall rule blocks the port.", Owner: "Payments team", By: "ada", Until: now.Add(20 * 24 * time.Hour)},
		{Vulnerability: "CVE-2026-0003", Reason: "It was accepted while the vendor prepared a fix.", Owner: "Platform team", By: "ada", Until: now.Add(-3 * 24 * time.Hour)},
	}
	active, covered, lapsed := risks.Split(all, list, g, now)
	p := plan.Build(plan.Input{Findings: active, Graph: g, Policy: plan.DefaultPolicy(), Now: now})
	r := Build(Input{Scope: "registry.example/shop/web:1.0", Findings: active, Graph: g, Plan: p, Now: now, Accepted: covered, Lapsed: lapsed})

	if r.Counts.Accepted != 1 || r.Counts.ByBucket[FixNow] != 0 || len(r.Vulns) != 2 {
		t.Fatalf("counts = %+v, %d vulnerabilities", r.Counts, len(r.Vulns))
	}
	if len(r.Accepted) != 1 || r.Accepted[0].Vulnerability != "CVE-2026-0001" || r.Accepted[0].Days != 20 || !r.Accepted[0].Exploited || r.Accepted[0].Owner != "Payments team" {
		t.Errorf("accepted = %+v", r.Accepted)
	}
	if len(r.Lapsed) != 1 || r.Lapsed[0].Vulnerability != "CVE-2026-0003" || r.Lapsed[0].Days != 3 {
		t.Errorf("lapsed = %+v", r.Lapsed)
	}
	said := strings.Join(r.Takeaways, " | ")
	for _, must := range []string{"1 vulnerability has been accepted for now and is not counted here. 1 of them is being used in real attacks.", "The decision to accept 1 vulnerability has run out. It is counted again."} {
		if !strings.Contains(said, must) {
			t.Errorf("the summary %q is missing %q", said, must)
		}
	}
	for _, f := range r.Fixes {
		if strings.Contains(f.Title, "openssl") {
			t.Errorf("an accepted risk is still in the plan: %s", f.Title)
		}
	}
	var page, text bytes.Buffer
	if err := WriteHTML(&page, r, 0); err != nil {
		t.Fatal(err)
	}
	if err := WriteText(&text, r, 5); err != nil {
		t.Fatal(err)
	}
	for _, must := range []string{`Accepted risks <span class="n">(1)</span>`, `id="accepted"`, "Used in real attacks", "20 days left", "Payments team", "recorded by ada", "The fix breaks the payment terminal driver.", "Ended: these are counted again", "3 days ago"} {
		if !strings.Contains(page.String(), must) {
			t.Errorf("the page is missing %q", must)
		}
	}
	for _, must := range []string{"ACCEPTED RISKS", "[Until ", "CVE-2026-0001 openssl-libs in registry.example/shop/web:1.0 (used in real attacks)", "[Ended ", "Counted again."} {
		if !strings.Contains(text.String(), must) {
			t.Errorf("the text report is missing %q", must)
		}
	}
	// With nothing accepted there is no such tab.
	plainRep := build(t, all...)
	page.Reset()
	if err := WriteHTML(&page, plainRep, 0); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(page.String(), `data-tab="accepted"`) || strings.Contains(strings.Join(plainRep.Takeaways, " "), "accepted") {
		t.Error("a report with nothing accepted mentions accepted risks")
	}
}
