package explain

import (
	"bytes"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/radmike78/scanner/pkg/asset"
	"github.com/radmike78/scanner/pkg/contentscan"
	"github.com/radmike78/scanner/pkg/feed"
	"github.com/radmike78/scanner/pkg/finding"
	"github.com/radmike78/scanner/pkg/plan"
)

func leaky(a *asset.Asset) {
	a.Facts.Secrets = []contentscan.Hit{
		{Kind: contentscan.Secret, Rule: "aws-access-key", What: "an AWS access key", Path: "/app/.env", Line: 3, Confidence: contentscan.Confirmed},
		{Kind: contentscan.Secret, Rule: "private-key", What: "a private key", Path: "/root/.ssh/id_rsa", Line: 1, Confidence: contentscan.Confirmed, Buried: true},
		{Kind: contentscan.Secret, Rule: "github-token", What: "a GitHub access token", Path: "the image's build history", Name: "ARG GH_TOKEN", Confidence: contentscan.Confirmed},
		{Kind: contentscan.Secret, Rule: "password-in-settings", What: "what looks like a password or key in a settings file", Path: "/app/config.yml", Line: 12, Name: "db_password", Confidence: contentscan.Likely},
	}
	a.Facts.Suspicious = []contentscan.Hit{
		{Kind: contentscan.Suspicious, Rule: "mining-pool", What: "the address of a cryptocurrency mining pool", Path: "/usr/local/bin/start.sh", Line: 4, Confidence: contentscan.Confirmed},
	}
}

func TestCredentialsAndSignsOfHarmAreReportedWithWhatToDo(t *testing.T) {
	r := buildOn(t, leaky, vuln("CVE-2026-0001", "openssl-libs", "3.0.7-1.el9", "3.0.7-9.el9", nil))
	if len(r.Left) != 1 {
		t.Fatalf("left = %+v", r.Left)
	}
	l := r.Left[0]
	if len(l.Credentials) != 4 || len(l.Harm) != 1 || l.Sure != 3 {
		t.Fatalf("credentials %d (sure %d), harm %d", len(l.Credentials), l.Sure, len(l.Harm))
	}
	if r.Counts.Credentials != 3 || r.Counts.PossibleCredentials != 1 || r.Counts.SignsOfHarm != 1 {
		t.Errorf("counts = %+v", r.Counts)
	}
	// What to do depends on where it is: a deleted file is still in the
	// image, and a build argument is recorded for good.
	for i, must := range []string{"when it starts", "every layer stays readable", "build secret mount", "say whether it is a real password"} {
		if !strings.Contains(l.Credentials[i].Do, must) {
			t.Errorf("credential %d: %q is missing %q", i, l.Credentials[i].Do, must)
		}
	}
	// Both come before any CVE in what a reader sees first, harm first.
	if len(r.Takeaways) < 2 || !strings.Contains(r.Takeaways[0], "to do harm") || !strings.Contains(r.Takeaways[1], "3 credentials are stored") {
		t.Errorf("takeaways = %q", r.Takeaways)
	}
	if got := l.Credentials[3].Place(); got != "/app/config.yml, line 12 (db_password)" {
		t.Errorf("place = %q", got)
	}

	var text bytes.Buffer
	if err := WriteText(&text, r, 5); err != nil {
		t.Fatal(err)
	}
	for _, must := range []string{"CREDENTIALS AND SIGNS OF HARM", "[Look now] The address of a cryptocurrency mining pool", "[Replace it] An AWS access key", "[Check it]", "removed in a later layer, and still in the image", "A value is never shown"} {
		if !strings.Contains(text.String(), must) {
			t.Errorf("the text report is missing %q", must)
		}
	}
	var page bytes.Buffer
	if err := WriteHTML(&page, r, 0); err != nil {
		t.Fatal(err)
	}
	for _, must := range []string{`Credentials and harm <span class="n">(5)</span>`, `id="left"`, "An AWS access key", "/root/.ssh/id_rsa", "What Krino checks here, and what it does not"} {
		if !strings.Contains(page.String(), must) {
			t.Errorf("the page is missing %q", must)
		}
	}
	// A tab the page's script does not know by name is a tab that opens
	// nothing. This was the case for this one when it was first added.
	script := page.String()[strings.Index(page.String(), "var names={"):]
	script = script[:strings.Index(script, "}")]
	for _, m := range regexp.MustCompile(`data-tab="([a-z]+)"`).FindAllStringSubmatch(page.String(), -1) {
		if !strings.Contains(script, m[1]+":1") {
			t.Errorf("the tab %q is not one the page's script will open", m[1])
		}
	}
}

func TestAnImageWithNothingLeftInItHasNoSuchSection(t *testing.T) {
	r := buildOn(t, nil, vuln("CVE-2026-0001", "openssl-libs", "3.0.7-1.el9", "3.0.7-9.el9", nil))
	if len(r.Left) != 0 || r.Counts.Credentials+r.Counts.SignsOfHarm != 0 {
		t.Fatalf("left = %+v", r.Left)
	}
	var text, page bytes.Buffer
	if err := WriteText(&text, r, 5); err != nil {
		t.Fatal(err)
	}
	if err := WriteHTML(&page, r, 0); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(text.String(), "CREDENTIALS AND SIGNS") || strings.Contains(page.String(), "Credentials and harm") {
		t.Error("an image with nothing left in it shows the section")
	}
}

func TestOnePossiblePasswordIsAQuestionNotAnAlarm(t *testing.T) {
	r := buildOn(t, func(a *asset.Asset) {
		a.Facts.Secrets = []contentscan.Hit{{Kind: contentscan.Secret, Rule: "password-in-settings", What: "what looks like a password or key in a settings file", Path: "/app/config.yml", Line: 2, Name: "password", Confidence: contentscan.Likely}}
	})
	if r.Counts.Credentials != 0 || r.Counts.PossibleCredentials != 1 {
		t.Fatalf("counts = %+v", r.Counts)
	}
	if len(r.Takeaways) == 0 || !strings.Contains(r.Takeaways[0], "1 value reads like a password") {
		t.Errorf("takeaways = %q", r.Takeaways)
	}
}

// A list of what is under attack that came from a copy saved days ago is
// used, and the report says how old it is.
func TestASavedCopyOfAttackDataIsSaidWithItsAge(t *testing.T) {
	feeds := func(days int, saved bool) []feed.State {
		return []feed.State{{SourceID: "cisa-kev", Records: 1800, LastSuccess: now.Add(-time.Duration(days) * 24 * time.Hour), Saved: saved}}
	}
	one := vuln("CVE-2026-0001", "openssl-libs", "3.0.7-1.el9", "3.0.7-9.el9", nil)
	g := &asset.Graph{Assets: []asset.Asset{{ID: img, Kind: asset.KindContainerImage, Name: "registry.example/shop/web:1.0"}}}
	say := func(fs []feed.State) string {
		p := plan.Build(plan.Input{Findings: []finding.Finding{one}, Graph: g, Policy: plan.DefaultPolicy(), Now: now})
		return strings.Join(Build(Input{Scope: "x", Findings: []finding.Finding{one}, Graph: g, Plan: p, Now: now, Feeds: fs}).Takeaways, " | ")
	}
	if got := say(feeds(9, true)); !strings.Contains(got, "Attack data from cisa-kev came from a copy saved by an earlier scan, and is 9 days old.") {
		t.Errorf("nine days, saved: %s", got)
	}
	if got := say(feeds(1, true)); strings.Contains(got, "saved by an earlier scan") {
		t.Errorf("a day-old copy is not worth a warning: %s", got)
	}
	if got := say(feeds(9, false)); strings.Contains(got, "saved by an earlier scan") {
		t.Errorf("a fresh read of a list that has not changed in nine days is not a saved copy: %s", got)
	}
}

func TestExploitedAccordingToTheEUIsSaidInTheReport(t *testing.T) {
	r := buildOn(t, nil, vuln("CVE-2026-0002", "openssl-libs", "3.0.7-1.el9", "3.0.7-9.el9", func(f *finding.Finding) {
		f.Threat = finding.Threat{EUExploited: true, EUVDID: "EUVD-2026-5002", EUExploitedAt: now.Add(-48 * time.Hour), CVSSBase: 7.5}
		f.Score = &finding.Score{Value: 90, Action: finding.ActionAct}
	}))
	var page bytes.Buffer
	if err := WriteHTML(&page, r, 0); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(page.String(), "The EU Vulnerability Database marks it as exploited (EUVD-2026-5002).") || !strings.Contains(page.String(), "Yes, according to the EU Vulnerability Database, since ") || strings.Contains(page.String(), "CISA's list of known exploited") {
		t.Error("the report does not say the EU database marks it as exploited")
	}
	if r.Counts.ByBucket[FixNow] != 1 {
		t.Errorf("buckets = %+v", r.Counts.ByBucket)
	}
}
