package evidence

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/radmike78/scanner/pkg/accept"
	"github.com/radmike78/scanner/pkg/asset"
	"github.com/radmike78/scanner/pkg/contentscan"
	"github.com/radmike78/scanner/pkg/finding"
)

var t0 = time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)

const shop, other = "registry.example/shop/web", "registry.example/shop/api"

func found(image, pkg, id string, sev finding.Severity, fixed string) finding.Finding {
	return finding.Finding{ID: image + id + pkg, RuleID: id, Category: finding.CategoryVulnerability, Asset: "img:" + image, Severity: sev, FixedVersion: fixed,
		VulnTitle: "A flaw in " + pkg, Package: &finding.PackageRef{PackageID: "deb:" + pkg, Name: pkg, Version: "1.0", Type: "deb"}}
}

func graph(images ...string) *asset.Graph {
	g := &asset.Graph{}
	for _, name := range images {
		g.Assets = append(g.Assets, asset.Asset{ID: "img:" + name, Kind: asset.KindContainerImage, Name: name + ":1.4",
			Packages: []asset.Package{{Name: "openssl", Version: "1.0", PURL: "pkg:deb/debian/openssl@1.0"}, {Name: "flask", Version: "3.0", PURL: "pkg:pypi/flask@3.0"}},
			Facts:    &asset.Facts{Secrets: []contentscan.Hit{{What: "a password"}}}})
	}
	return g
}

func scan(now time.Time) Input {
	exploited := found(shop, "freetype", "CVE-2025-27363", finding.SeverityHigh, "2.12.1-5+deb12u4")
	exploited.Threat = finding.Threat{KEV: true, KEVAddedAt: t0.AddDate(0, -6, 0), KEVDueAt: t0.AddDate(0, -5, 0), EUExploited: true, EUVDID: "EUVD-2025-6367", CVSSBase: 8.1, CVSSVector: "CVSS:3.1/AV:N"}
	return Input{Now: now, Tool: "Krino test", Graph: graph(shop),
		Findings: []finding.Finding{exploited, found(shop, "openssl", "CVE-2026-1000", finding.SeverityCritical, "3.0.9"), found(shop, "zlib", "CVE-2026-2000", finding.SeverityLow, "")}}
}

func build(t *testing.T, in Input) (map[string]string, *History) {
	t.Helper()
	files, hist, err := Build(in)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]string{}
	for _, f := range files {
		out[f.Name] = string(f.Data)
	}
	return out, hist
}

type report struct {
	URI    string                    `json:"certificationPackageOverviewUri"`
	Period struct{ From, To string } `json:"reportPeriod"`
	Vulns  []map[string]any          `json:"vulnerabilities"`
	Active []map[string]any          `json:"activeVulnerabilities"`
	Acc    []struct {
		Detail    map[string]any `json:"vulnerabilityDetail"`
		Rationale string         `json:"acceptanceRationale"`
	} `json:"acceptedVulnerabilities"`
}

func parse(t *testing.T, text string) report {
	t.Helper()
	var r report
	if err := json.Unmarshal([]byte(text), &r); err != nil {
		t.Fatal(err)
	}
	return r
}

func byID(rows []map[string]any, id string) map[string]any {
	for _, r := range rows {
		if r["providerTrackingId"] == id {
			return r
		}
	}
	return nil
}

// A scan fills in what a scan knows, and leaves the provider's evaluation
// out. Being in a list of exploited vulnerabilities does not change that.
func TestTheScanFillsInDetectionAndNeverTheEvaluation(t *testing.T) {
	files, hist := build(t, scan(t0))
	r := parse(t, files["fedramp/vulnerability-detail-report.json"])
	if r.URI != NoPackageURI || len(r.Vulns) != 3 {
		t.Fatalf("report = %+v", r)
	}
	id := TrackingID(shop, "freetype", "CVE-2025-27363")
	v := byID(r.Vulns, id)
	if v == nil {
		t.Fatalf("no entry for %s", id)
	}
	det, _ := v["detection"].(map[string]any)
	if det["detectedAt"] != "2026-12-01T09:00:00Z" || det["detectionSource"] != "Krino test image scan" || !strings.HasPrefix(v["vulnerabilityDescription"].(string), "CVE-2025-27363 in freetype 1.0 in "+shop) {
		t.Errorf("entry = %v", v)
	}
	for _, key := range []string{"isLikelyExploitable", "isInternetReachable", "currentRating", "evaluationCompletedAt", "finalDisposition", "overdueStatus"} {
		if _, ok := v[key]; ok {
			t.Errorf("%s was filled in, and nobody evaluated it", key)
		}
	}
	more, _ := v["supplementaryRiskInformation"].(string)
	if !strings.Contains(more, "CISA's catalogue") || !strings.Contains(more, "has not yet recorded its evaluation") {
		t.Errorf("supplementary = %q", more)
	}
	if !strings.Contains(files["fedramp/evaluations-to-fill-in.json"], id) {
		t.Error("the sheet to fill in does not list it")
	}
	text := files["fedramp/monthly-report.md"]
	for _, want := range []string{"| Open now | 3 |", "3 vulnerabilities are not evaluated", "do not yet name your certification package", "No certification class was given", "VDR-TFR-KEV"} {
		if !strings.Contains(text, want) {
			t.Errorf("the monthly report does not say %q", want)
		}
	}
	if hist.Items[id] == nil || !hist.Items[id].DetectedAt.Equal(t0) || !hist.LastReport.Equal(t0) {
		t.Errorf("history = %+v", hist.Items[id])
	}
	if _, ok := files["README.md"]; !ok {
		t.Error("no README")
	}
}

// The date something was first found is kept, and what a later scan of the
// same image no longer finds is remediated. An image the later scan did
// not look at says nothing.
func TestWhatALaterScanNoLongerFindsIsRemediated(t *testing.T) {
	first := scan(t0)
	first.Graph = graph(shop, other)
	first.Findings = append(first.Findings, found(other, "curl", "CVE-2026-3000", finding.SeverityHigh, "8.0"))
	_, hist := build(t, first)

	later := scan(t0.AddDate(0, 0, 10))
	later.History, later.Class = hist, "c"
	later.Findings = later.Findings[:2] // zlib is gone; the other image was not scanned
	files, hist2 := build(t, later)
	r := parse(t, files["fedramp/vulnerability-detail-report.json"])
	if r.Period.From != "2026-12-01T09:00:00Z" || r.Period.To != "2026-12-11T09:00:00Z" {
		t.Errorf("period = %+v", r.Period)
	}
	gone := byID(r.Vulns, TrackingID(shop, "zlib", "CVE-2026-2000"))
	if gone == nil || gone["finalDisposition"] != "Remediated" {
		t.Errorf("zlib = %v", gone)
	}
	still := byID(r.Vulns, TrackingID(shop, "openssl", "CVE-2026-1000"))
	if still["detection"].(map[string]any)["detectedAt"] != "2026-12-01T09:00:00Z" {
		t.Errorf("the first detection was not kept: %v", still)
	}
	// Ten days without an evaluation is past a Class C provider's five.
	od, _ := still["overdueStatus"].(map[string]any)
	if od["isOverdue"] != true || !strings.Contains(od["explanation"].(string), "VER-TFR-EVU") || !strings.Contains(od["explanation"].(string), "6 December 2026") {
		t.Errorf("overdue = %v", od)
	}
	curl := TrackingID(other, "curl", "CVE-2026-3000")
	if byID(r.Vulns, curl) != nil || !hist2.Items[curl].GoneAt.IsZero() {
		t.Error("an image that was not scanned was reported on")
	}
	if !strings.Contains(files["fedramp/monthly-report.md"], "| No longer detected, so remediated, in this period | 1 |") {
		t.Error("the monthly report does not count it")
	}
	if !strings.Contains(files["pci-dss/evidence.md"], "1 vulnerability found by an earlier scan and no longer found by this one") {
		t.Error("the PCI paper does not count the rescan")
	}
	// The history is not used for anything the active list should hold.
	h := parse(t, files["fedramp/historical-ver-activity.json"])
	if len(h.Active) != 2 {
		t.Errorf("active = %d", len(h.Active))
	}
}

func yesNo(v bool) *bool { return &v }
func n(v int) *int       { return &v }

// With the provider's evaluation, the due date is the one FedRAMP's table
// gives, counted from the evaluation.
func TestDueDatesComeFromTheProvidersEvaluation(t *testing.T) {
	id := TrackingID(shop, "openssl", "CVE-2026-1000")
	for _, c := range []struct {
		class         string
		rating        int
		lev, irv      bool
		after         time.Duration
		late          bool
		wantInExplain string
	}{
		{"c", 4, true, true, 5 * 24 * time.Hour, true, "N4"}, // four days
		{"c", 4, true, false, 5 * 24 * time.Hour, false, ""}, // eight
		{"d", 5, true, true, 13 * time.Hour, true, "N5"},     // twelve hours
		{"b", 3, false, false, 191 * 24 * time.Hour, false, ""},
		{"b", 1, true, true, 400 * 24 * time.Hour, false, ""}, // no timeframe at N1
	} {
		in := scan(t0.Add(c.after))
		in.Class = c.class
		in.History = &History{Items: map[string]*Seen{id: {Vulnerability: "CVE-2026-1000", Package: "openssl", Where: shop, DetectedAt: t0.Add(-time.Hour)}}}
		in.Evaluations = map[string]Evaluation{id: {At: t0, LikelyExploitable: yesNo(c.lev), InternetReachable: yesNo(c.irv), Rating: n(c.rating), Impact: "One agency disrupted", Note: "Waiting on the vendor."}}
		files, _ := build(t, in)
		v := byID(parse(t, files["fedramp/vulnerability-detail-report.json"]).Vulns, id)
		if v["evaluationCompletedAt"] != "2026-12-01T09:00:00Z" || v["isLikelyExploitable"] != c.lev || v["isInternetReachable"] != c.irv || v["currentRating"] != float64(c.rating) || v["potentialAgencyImpact"] != "One agency disrupted" {
			t.Errorf("%+v: entry = %v", c, v)
		}
		od, has := v["overdueStatus"].(map[string]any)
		if c.rating == 1 {
			if has {
				t.Errorf("N1 has no timeframe, and got %v", od)
			}
			continue
		}
		if od["isOverdue"] != c.late {
			t.Errorf("%+v: overdue = %v", c, od)
		}
		if c.late && (!strings.Contains(od["explanation"].(string), c.wantInExplain) || !strings.Contains(od["explanation"].(string), "Waiting on the vendor.")) {
			t.Errorf("%+v: explanation = %v", c, od["explanation"])
		}
	}
}

// The table is FedRAMP's, cell for cell.
func TestTheTimeframesAreTheOnesPublished(t *testing.T) {
	d, h := 24*time.Hour, time.Hour
	want := map[string]map[int][3]time.Duration{
		"b": {5: {4 * d, 8 * d, 32 * d}, 4: {8 * d, 32 * d, 64 * d}, 3: {32 * d, 64 * d, 192 * d}, 2: {96 * d, 160 * d, 192 * d}},
		"c": {5: {2 * d, 4 * d, 16 * d}, 4: {4 * d, 8 * d, 64 * d}, 3: {16 * d, 32 * d, 128 * d}, 2: {48 * d, 128 * d, 192 * d}},
		"d": {5: {12 * h, 1 * d, 8 * d}, 4: {2 * d, 8 * d, 32 * d}, 3: {8 * d, 16 * d, 64 * d}, 2: {24 * d, 96 * d, 192 * d}},
	}
	for class, rows := range want {
		for rating, cells := range rows {
			if mitigate[class][rating] != cells {
				t.Errorf("class %s N%d = %v, published %v", class, rating, mitigate[class][rating], cells)
			}
		}
		if len(mitigate[class]) != 4 {
			t.Errorf("class %s has %d rows", class, len(mitigate[class]))
		}
	}
	if evaluate["b"] != 7*d || evaluate["c"] != 5*d || evaluate["d"] != 2*d || acceptAfter != 192*d {
		t.Error("the evaluation or acceptance timeframes differ from the published ones")
	}
}

// An accepted risk goes in the accepted list with its reason, and nowhere
// else.
func TestAnAcceptedRiskIsReportedAsAccepted(t *testing.T) {
	in := scan(t0)
	in.Accepted = []accept.Risk{{ID: "a1", Vulnerability: "CVE-2026-2000", Where: shop, Reason: "The affected function is not used.", Owner: "Platform team", By: "ada", At: t0.AddDate(0, 0, -3), Until: t0.AddDate(0, 2, 0)}}
	files, _ := build(t, in)
	id := TrackingID(shop, "zlib", "CVE-2026-2000")
	if byID(parse(t, files["fedramp/vulnerability-detail-report.json"]).Vulns, id) != nil {
		t.Error("it is also in the list of vulnerabilities that are not accepted")
	}
	a := parse(t, files["fedramp/accepted-vulnerability-info.json"]).Acc
	if len(a) != 1 || a[0].Detail["providerTrackingId"] != id || !strings.Contains(a[0].Rationale, "The affected function is not used. Owner: Platform team. Accepted by ada on 28 November 2026, until 1 February 2027.") {
		t.Errorf("accepted = %+v", a)
	}
	if strings.Contains(files["eu-cra/draft-notices.md"], "CVE-2026-2000") {
		t.Error("an accepted, unexploited vulnerability has a draft notice")
	}
}

func TestAnEvaluationThatMakesNoSenseIsRefused(t *testing.T) {
	for _, e := range []Evaluation{{Rating: n(6)}, {NextRating: n(-1)}, {At: t0.AddDate(0, 0, 2)}, {Disposition: "Remediated"}, {Disposition: "Done"}} {
		in := scan(t0)
		in.Evaluations = map[string]Evaluation{"KRN-1": e}
		if _, _, err := Build(in); err == nil {
			t.Errorf("%+v was accepted", e)
		}
	}
	in := scan(t0)
	in.Class = "a"
	if _, _, err := Build(in); err == nil {
		t.Error("class a was accepted, and Krino has no timeframes for it")
	}
}

// A draft is written for what is listed as exploited. It says a listing is
// not awareness, and works out a deadline only from a time the
// manufacturer gave.
func TestEuropeanDraftsLeaveTheManufacturersPartsEmpty(t *testing.T) {
	files, _ := build(t, scan(t0))
	text := files["eu-cra/draft-notices.md"]
	for _, want := range []string{"## CVE-2025-27363", "A scan result is not a duty to report", "No time of becoming aware is recorded", "| v20. EUVD ID | early warning | EUVD-2025-6367 |",
		"**FOR YOU TO FILL IN: in UTC. The time you became aware, not the time of the scan**", "taken from the image's name", "| 7. Product Version | early warning | 1.4 |", "update to 2.12.1-5+deb12u4"} {
		if !strings.Contains(text, want) {
			t.Errorf("the drafts do not say %q", want)
		}
	}
	if strings.Contains(text, "## CVE-2026-1000") {
		t.Error("a vulnerability nobody lists as exploited has a draft")
	}
	in := scan(t0)
	in.Product, in.ProductVersion = "Shop Web", "4.2"
	in.Aware = map[string]time.Time{"CVE-2025-27363": t0.Add(-30 * time.Hour)}
	files, _ = build(t, in)
	text = files["eu-cra/draft-notices.md"]
	for _, want := range []string{"Early warning by 1 December 2026, 03:00 UTC (this has passed)", "Vulnerability notification by 3 December 2026, 03:00 UTC\n", "| 6. Product Name | early warning | Shop Web |", "30 November 2026, 03:00 UTC (as you gave it)"} {
		if !strings.Contains(text, want) {
			t.Errorf("with a time of awareness, the drafts do not say %q", want)
		}
	}
	var doc struct {
		Drafts []struct {
			Fields []struct {
				Field string `json:"field"`
				Yours bool   `json:"for_you_to_fill_in"`
			}
		}
	}
	if err := json.Unmarshal([]byte(files["eu-cra/draft-notices.json"]), &doc); err != nil || len(doc.Drafts) != 1 {
		t.Fatalf("%v %+v", err, doc)
	}
	mine := map[string]bool{}
	for _, f := range doc.Drafts[0].Fields {
		mine[f.Field] = f.Yours
	}
	for _, f := range []string{"5", "15", "16", "17", "v25", "v27"} {
		if !mine[f] {
			t.Errorf("field %s is the manufacturer's, and is not marked so", f)
		}
	}
	if mine["v26"] {
		t.Error("the time of awareness was given, and is still marked as missing")
	}

	quiet := scan(t0)
	quiet.Findings = quiet.Findings[1:]
	files, _ = build(t, quiet)
	if !strings.Contains(files["eu-cra/draft-notices.md"], "## Nothing to draft") || !strings.Contains(files["eu-cra/draft-notices.md"], "That is not proof that none is being exploited") {
		t.Error("with nothing exploited, it does not say so plainly")
	}
}

func TestThePCIPaperCountsAndDoesNotClaim(t *testing.T) {
	in := scan(t0.AddDate(0, 0, 40))
	id := TrackingID(shop, "openssl", "CVE-2026-1000")
	in.History = &History{Items: map[string]*Seen{id: {Vulnerability: "CVE-2026-1000", Package: "openssl", Where: shop, DetectedAt: t0}}}
	files, _ := build(t, in)
	text := files["pci-dss/evidence.md"]
	for _, want := range []string{
		"3 vulnerabilities open in the software scanned: 1 critical, 1 high, 0 medium, 1 low, 0 not rated. These are the ratings of the scanner's sources, not your ranking.",
		"2 software components in 1 image: 1 deb, 1 pypi.",
		"2 open vulnerabilities with a fix published and not yet taken, of which 1 rated critical",
		"1 of those critical ones were first found by Krino more than 30 days ago: CVE-2026-1000.",
		"1 credential found left in the images scanned",
		"It is not an assessment, and it\ndoes not say that any requirement is met.",
		"Krino is not one, and nothing here counts towards it.",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("the PCI paper does not say %q", want)
		}
	}
	var doc struct {
		Requirements []struct{ Requirement string } `json:"requirements"`
	}
	if err := json.Unmarshal([]byte(files["pci-dss/evidence.json"]), &doc); err != nil || len(doc.Requirements) != 9 {
		t.Errorf("%v, %d requirements", err, len(doc.Requirements))
	}
}

// What a publisher wrote about a flaw cannot break a table or start markup.
func TestPublishedTextCannotBreakThePapers(t *testing.T) {
	in := scan(t0)
	in.Findings[0].VulnTitle = "Bad | title\n<script>alert(1)</script>"
	files, _ := build(t, in)
	for name, text := range files {
		if strings.HasSuffix(name, ".md") && (strings.Contains(text, "<script>") || strings.Contains(text, "Bad | title")) {
			t.Errorf("%s carries the text unescaped", name)
		}
	}
}

// The sheet the papers hand out has an empty date on every line. Lines a
// person did not get to keep it, and the file must still be read.
func TestAnEvaluationSheetIsReadAsAPersonFillsItIn(t *testing.T) {
	sheet := `{
	 "KRN-1": {"vulnerability":"CVE-2026-0001","where":"web","evaluated_at":"","likely_exploitable":null,"internet_reachable":null,"rating":null,"potential_agency_impact":"","note":""},
	 "KRN-2": {"evaluated_at":"2026-12-02","likely_exploitable":false,"internet_reachable":true,"rating":2,"next_reduction_at":"2026-12-20T09:30:00+01:00"},
	 "KRN-3": {"evaluated_at":" 2026-12-02T10:00:00Z ","rating":0}
	}`
	var got map[string]Evaluation
	if err := json.Unmarshal([]byte(sheet), &got); err != nil {
		t.Fatal(err)
	}
	if !got["KRN-1"].At.IsZero() || got["KRN-1"].Rating != nil {
		t.Errorf("an untouched line: %+v", got["KRN-1"])
	}
	two := got["KRN-2"]
	if !two.At.Equal(time.Date(2026, 12, 2, 0, 0, 0, 0, time.UTC)) || two.LikelyExploitable == nil || *two.LikelyExploitable || two.InternetReachable == nil || !*two.InternetReachable ||
		two.Rating == nil || *two.Rating != 2 || !two.NextAt.Equal(time.Date(2026, 12, 20, 8, 30, 0, 0, time.UTC)) {
		t.Errorf("a filled-in line: %+v", two)
	}
	if !got["KRN-3"].At.Equal(time.Date(2026, 12, 2, 10, 0, 0, 0, time.UTC)) || *got["KRN-3"].Rating != 0 {
		t.Errorf("a date with a time: %+v", got["KRN-3"])
	}
	var bad map[string]Evaluation
	if err := json.Unmarshal([]byte(`{"KRN-1":{"evaluated_at":"next Tuesday"}}`), &bad); err == nil || !strings.Contains(err.Error(), "is not a date") {
		t.Errorf("a date that is not one: %v", err)
	}
	// Written out and read back, an evaluation is unchanged.
	b, err := json.Marshal(got)
	if err != nil {
		t.Fatal(err)
	}
	var again map[string]Evaluation
	if err := json.Unmarshal(b, &again); err != nil || !again["KRN-2"].At.Equal(two.At) || !again["KRN-2"].NextAt.Equal(two.NextAt) || *again["KRN-2"].Rating != 2 {
		t.Errorf("round trip: %v %+v", err, again["KRN-2"])
	}
}

// What the findings were measured against goes with them: the list of
// what is installed, in both standard formats, when the scan recorded one.
func TestThePackCarriesTheBillOfMaterials(t *testing.T) {
	in := scan(time.Date(2026, 12, 20, 9, 0, 0, 0, time.UTC))
	in.Graph.Assets[0].Packages = nil
	files, _ := build(t, in)
	for name := range files {
		if strings.HasPrefix(name, "bill-of-materials/") {
			t.Fatalf("a scan that recorded nothing installed gave %s", name)
		}
	}
	if strings.Contains(files["README.md"], "bill-of-materials") {
		t.Fatal("the README names a folder that is not there")
	}

	in.Graph.Assets[0].Packages = []asset.Package{{Name: "openssl", Version: "3.0.11-1", Type: "deb", Arch: "amd64"}}
	files, _ = build(t, in)
	cdx, spdx := files["bill-of-materials/bill-of-materials.cdx.json"], files["bill-of-materials/bill-of-materials.spdx.json"]
	if !strings.Contains(cdx, `"bomFormat": "CycloneDX"`) && !strings.Contains(cdx, `"bomFormat":"CycloneDX"`) {
		t.Fatalf("the CycloneDX list:\n%.300s", cdx)
	}
	if !strings.Contains(spdx, "SPDX-2.3") || !strings.Contains(spdx, "openssl") {
		t.Fatalf("the SPDX list:\n%.300s", spdx)
	}
	if !strings.Contains(files["README.md"], "`bill-of-materials/`") {
		t.Fatal("the README does not say the list is there")
	}
}
