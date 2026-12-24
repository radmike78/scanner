// Package evidence turns a scan into the papers an auditor or a regulator
// asks for: a FedRAMP vulnerability report, drafts for the European Union's
// Cyber Resilience Act, and a summary for a PCI DSS assessor.
//
// A scan can state what was found, in what, and when. It cannot state what
// only the organisation can decide: how much harm a flaw could do to its
// customers, whether it can be reached, when the organisation became
// aware. Everything here keeps the two apart. What Krino knows is filled
// in. What a person must decide is left empty and named, never guessed.
package evidence

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/radmike78/scanner/pkg/accept"
	"github.com/radmike78/scanner/pkg/asset"
	"github.com/radmike78/scanner/pkg/feed"
	"github.com/radmike78/scanner/pkg/finding"
	"github.com/radmike78/scanner/pkg/sbom"
)

// Input is one scan and what the organisation has recorded about it.
type Input struct {
	Findings []finding.Finding
	Graph    *asset.Graph
	Feeds    []feed.State
	// Accepted are the risks someone has accepted until a date.
	Accepted []accept.Risk
	// History is when each vulnerability was first found. Nil starts one.
	History *History
	// Evaluations are the organisation's own decisions about each
	// vulnerability, by tracking number.
	Evaluations map[string]Evaluation
	Now         time.Time
	// Tool names what did the scanning: "Krino 0.1.0".
	Tool string

	// Class is the FedRAMP certification class: b, c or d. Empty leaves
	// out everything that depends on it.
	Class string
	// PackageURI is the address of the provider's Certification Package
	// Overview, which every FedRAMP report must carry.
	PackageURI string
	// Since is the start of the period reported on. Zero means since the
	// last report, or this scan when there was none.
	Since time.Time

	// Product and ProductVersion name the product a manufacturer places
	// on the market, for the European drafts. Empty uses the image.
	Product, ProductVersion string
	// Aware is when the manufacturer became aware that a vulnerability
	// in its product is being exploited, by vulnerability number. Only
	// the manufacturer can say.
	Aware map[string]time.Time
}

// File is one paper, by its path in the pack.
type File struct {
	Name string
	Data []byte
}

// History is what earlier scans found, kept so that a report can say when
// something was first detected and when it stopped being detected.
type History struct {
	Version    int              `json:"version"`
	LastReport time.Time        `json:"last_report,omitzero"`
	Items      map[string]*Seen `json:"items"`
}

// Seen is one vulnerability in one package of one image.
type Seen struct {
	Vulnerability string    `json:"vulnerability"`
	Package       string    `json:"package,omitempty"`
	Where         string    `json:"where"`
	Description   string    `json:"description,omitempty"`
	DetectedAt    time.Time `json:"detected_at"`
	LastSeen      time.Time `json:"last_seen"`
	// GoneAt is the first scan of the same image that no longer found it.
	GoneAt time.Time `json:"gone_at,omitzero"`
}

// Evaluation is what the organisation decided about one vulnerability.
// Krino never fills one in.
type Evaluation struct {
	At                time.Time `json:"evaluated_at,omitzero"`
	LikelyExploitable *bool     `json:"likely_exploitable"`
	InternetReachable *bool     `json:"internet_reachable"`
	// Rating is the Potential Agency Impact N-rating, 0 to 5.
	Rating *int   `json:"rating"`
	Impact string `json:"potential_agency_impact,omitempty"`
	// NextAt and NextRating are the next planned reduction.
	NextAt     time.Time `json:"next_reduction_at,omitzero"`
	NextRating *int      `json:"next_reduction_rating,omitempty"`
	// Disposition is how it ended, when it has: Fully Mitigated,
	// Partially Mitigated or False Positive. Remediated is not typed: it
	// is what a later scan shows.
	Disposition string `json:"disposition,omitempty"`
	Note        string `json:"note,omitempty"`
}

// UnmarshalJSON reads an evaluation the way a person fills one in. The
// sheet the papers hand out has an empty date on every line; a line left
// that way has no date, and is not a mistake. A date may be given with or
// without a time.
func (e *Evaluation) UnmarshalJSON(b []byte) error {
	type plain Evaluation
	raw := struct {
		*plain
		At     string `json:"evaluated_at"`
		NextAt string `json:"next_reduction_at"`
	}{plain: (*plain)(e)}
	if err := json.Unmarshal(b, &raw); err != nil {
		return err
	}
	for _, d := range []struct {
		name, text string
		into       *time.Time
	}{{"evaluated_at", raw.At, &e.At}, {"next_reduction_at", raw.NextAt, &e.NextAt}} {
		*d.into = time.Time{}
		text := strings.TrimSpace(d.text)
		if text == "" {
			continue
		}
		t, err := time.Parse(time.RFC3339, text)
		if err != nil {
			if t, err = time.Parse("2006-01-02", text); err != nil {
				return fmt.Errorf("%s %q is not a date. It is written as 2026-12-02 or 2026-12-02T10:00:00Z", d.name, text)
			}
		}
		*d.into = t.UTC()
	}
	return nil
}

// Done reports whether enough has been decided to count as evaluated.
func (e Evaluation) Done() bool {
	return !e.At.IsZero() && e.LikelyExploitable != nil && e.InternetReachable != nil && e.Rating != nil
}

// Check says what is wrong with an evaluation as it was typed.
func (e Evaluation) Check(id string, now time.Time) error {
	if e.Rating != nil && (*e.Rating < 0 || *e.Rating > 5) {
		return fmt.Errorf("%s: the rating is %d. It is a number from 0 to 5", id, *e.Rating)
	}
	if e.NextRating != nil && (*e.NextRating < 0 || *e.NextRating > 5) {
		return fmt.Errorf("%s: the next rating is %d. It is a number from 0 to 5", id, *e.NextRating)
	}
	if e.At.After(now.Add(time.Hour)) {
		return fmt.Errorf("%s: it is recorded as evaluated on %s, which has not happened yet", id, e.At.Format("2 January 2006"))
	}
	switch e.Disposition {
	case "", "Fully Mitigated", "Partially Mitigated", "False Positive":
	case "Remediated":
		return fmt.Errorf("%s: Remediated is not typed in. A vulnerability is remediated when a later scan of the same image no longer finds it", id)
	default:
		return fmt.Errorf("%s: %q is not a disposition. It is Fully Mitigated, Partially Mitigated or False Positive", id, e.Disposition)
	}
	return nil
}

// item is one vulnerability as the papers describe it.
type item struct {
	id     string
	seen   Seen
	f      finding.Finding // the finding it came from; zero when gone
	image  string          // the image's full name
	open   bool            // found in this scan
	risk   *accept.Risk    // set when accepted and not ended
	eval   Evaluation
	hasFix bool
}

// TrackingID is the number a vulnerability keeps from scan to scan: the
// same flaw in the same package of the same image, whatever the tag.
func TrackingID(where, pkg, vulnerability string) string {
	sum := sha256.Sum256([]byte(where + "\x00" + pkg + "\x00" + strings.ToUpper(vulnerability)))
	return fmt.Sprintf("KRN-%X", sum[:6])
}

// Build writes the pack. It returns the history to keep for next time.
func Build(in Input) ([]File, *History, error) {
	if in.Now.IsZero() {
		return nil, nil, fmt.Errorf("the time of the report is not set")
	}
	switch in.Class {
	case "", "b", "c", "d":
	default:
		return nil, nil, fmt.Errorf("class %q is not one Krino has timeframes for. It is b, c or d", in.Class)
	}
	for id, e := range in.Evaluations {
		if err := e.Check(id, in.Now); err != nil {
			return nil, nil, err
		}
	}
	items, hist := collect(in)
	since := in.Since
	if since.IsZero() {
		since = hist.LastReport
	}
	if since.IsZero() {
		since = in.Now
	}
	var files []File
	add := func(name string, data []byte) { files = append(files, File{name, data}) }
	fr, err := fedramp(in, items, since)
	if err != nil {
		return nil, nil, err
	}
	for _, f := range fr {
		add("fedramp/"+f.Name, f.Data)
	}
	for _, f := range cra(in, items) {
		add("eu-cra/"+f.Name, f.Data)
	}
	for _, f := range pci(in, items, since) {
		add("pci-dss/"+f.Name, f.Data)
	}
	// What the scan found installed, in both standard formats. The Cyber
	// Resilience Act asks a manufacturer to keep one, and auditors of the
	// other two ask to see what the findings were measured against.
	bom, installed := false, 0
	if in.Graph != nil {
		for i := range in.Graph.Assets {
			installed += len(in.Graph.Assets[i].Packages)
		}
	}
	// A scan that recorded nothing installed has no list to give.
	if installed > 0 {
		var made time.Time
		assets := make([]*asset.Asset, 0, len(in.Graph.Assets))
		for i := range in.Graph.Assets {
			a := &in.Graph.Assets[i]
			assets = append(assets, a)
			if a.CollectedAt.After(made) {
				made = a.CollectedAt
			}
		}
		for _, f := range [][2]string{{"cyclonedx", "bill-of-materials.cdx.json"}, {"spdx", "bill-of-materials.spdx.json"}} {
			data, err := sbom.Write(f[0], assets, made, strings.TrimPrefix(in.Tool, "Krino "))
			if err != nil {
				return nil, nil, fmt.Errorf("the bill of materials: %w", err)
			}
			add("bill-of-materials/"+f[1], data)
			bom = true
		}
	}
	add("README.md", []byte(readme(in, items, bom)))
	hist.LastReport = in.Now
	return files, hist, nil
}

// Observe records what one scan found, and returns the history to keep. It
// writes no papers. A console calls it as each scan finishes, so that the
// papers it later writes for any scan have the dates to draw on.
func Observe(in Input) *History {
	_, hist := collect(in)
	return hist
}

// collect lines up this scan with what earlier scans found.
func collect(in Input) ([]item, *History) {
	hist := &History{Version: 1, Items: map[string]*Seen{}}
	if in.History != nil {
		hist.LastReport = in.History.LastReport
		for id, s := range in.History.Items {
			if s != nil {
				c := *s
				hist.Items[id] = &c
			}
		}
	}
	names, scanned := map[string]string{}, map[string]bool{}
	if in.Graph != nil {
		for _, a := range in.Graph.Assets {
			names[a.ID] = a.Name
			if a.Kind == asset.KindContainerImage {
				scanned[accept.Repository(a.Name)] = true
			}
		}
	}
	_, covered, _ := accept.Split(in.Findings, in.Accepted, in.Graph, in.Now)
	accepted := map[string]*accept.Risk{}
	for i := range covered {
		accepted[covered[i].Finding.Key()] = &covered[i].Risk
	}
	byID := map[string]*item{}
	var order []string
	for _, f := range in.Findings {
		if f.Category != finding.CategoryVulnerability {
			continue
		}
		image := names[f.Asset]
		if image == "" {
			image = f.Asset
		}
		where, pkg := accept.Repository(image), ""
		if f.Package != nil {
			pkg = f.Package.Name
		}
		id := TrackingID(where, pkg, f.RuleID)
		if byID[id] != nil {
			continue
		}
		s := hist.Items[id]
		if s == nil {
			at := f.FirstSeen
			if at.IsZero() || at.After(in.Now) {
				at = in.Now
			}
			s = &Seen{Vulnerability: f.RuleID, Package: pkg, Where: where, DetectedAt: at}
			hist.Items[id] = s
		}
		s.LastSeen, s.GoneAt = in.Now, time.Time{}
		s.Description = describe(f)
		byID[id] = &item{id: id, seen: *s, f: f, image: image, open: true, risk: accepted[f.Key()], eval: in.Evaluations[id], hasFix: f.FixedVersion != ""}
		order = append(order, id)
	}
	// What an earlier scan of the same image found and this one did not
	// is no longer detected. An image this scan did not look at says
	// nothing either way.
	for id, s := range hist.Items {
		if byID[id] != nil {
			continue
		}
		// A report on an earlier scan knows nothing of what a later
		// scan found or was still finding.
		if s.DetectedAt.After(in.Now) || s.LastSeen.After(in.Now) {
			continue
		}
		if scanned[s.Where] && s.GoneAt.IsZero() {
			s.GoneAt = in.Now
		}
		byID[id] = &item{id: id, seen: *s, eval: in.Evaluations[id]}
		order = append(order, id)
	}
	sort.Strings(order)
	out := make([]item, 0, len(order))
	for _, id := range order {
		out = append(out, *byID[id])
	}
	return out, hist
}

// describe is one line about a vulnerability, from public records only.
func describe(f finding.Finding) string {
	text := firstOf(f.VulnTitle, f.Title, f.VulnSummary, f.Description)
	if len(text) > 300 {
		text = text[:297] + "..."
	}
	return strings.Join(strings.Fields(text), " ")
}

func firstOf(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}

// shown is an image's name as a person would say it. An image that was
// scanned from a saved file is named by the file, without the directory.
func shown(where string) string {
	if file, ok := strings.CutPrefix(where, "docker-archive:"); ok {
		return "the saved image " + file[strings.LastIndex(file, "/")+1:]
	}
	return where
}

// place names where a vulnerability is, in words.
func (it item) place() string {
	where := shown(it.seen.Where)
	if it.seen.Package == "" {
		return where
	}
	if it.f.Package != nil && it.f.Package.Version != "" {
		return fmt.Sprintf("%s %s in %s", it.seen.Package, it.f.Package.Version, where)
	}
	return fmt.Sprintf("%s in %s", it.seen.Package, where)
}

// rank orders severities, most severe first.
func rank(s finding.Severity) int {
	switch s {
	case finding.SeverityCritical:
		return 0
	case finding.SeverityHigh:
		return 1
	case finding.SeverityMedium:
		return 2
	case finding.SeverityLow:
		return 3
	}
	return 4
}

// known is what public sources say about a vulnerability that bears on how
// urgent it is. It names sources and dates, and nothing that helps an
// attacker.
func (it item) known() []string {
	var out []string
	t := it.f.Threat
	if t.KEV {
		line := "It is in CISA's catalogue of vulnerabilities known to be exploited"
		if !t.KEVAddedAt.IsZero() {
			line += ", added " + day(t.KEVAddedAt)
		}
		if !t.KEVDueAt.IsZero() {
			line += ", with a due date of " + day(t.KEVDueAt)
		}
		out = append(out, line+".")
	}
	if t.EUExploited {
		line := "The EU Vulnerability Database lists it as exploited"
		if t.EUVDID != "" {
			line += " (" + t.EUVDID + ")"
		}
		out = append(out, line+".")
	}
	if t.EPSS > 0 {
		out = append(out, fmt.Sprintf("EPSS gives it a %.1f%% chance of being exploited in the next 30 days.", t.EPSS*100))
	}
	if it.f.Severity != "" {
		sev := "The scanner's sources rate it " + string(it.f.Severity)
		if t.CVSSBase > 0 {
			sev += fmt.Sprintf(" (CVSS %.1f)", t.CVSSBase)
		}
		out = append(out, sev+".")
	}
	if it.open {
		if it.hasFix {
			out = append(out, "A fix is published: "+it.f.FixedVersion+".")
		} else {
			out = append(out, "No fix is published yet.")
		}
	}
	return out
}

func day(t time.Time) string  { return t.UTC().Format("2 January 2006") }
func when(t time.Time) string { return t.UTC().Format("2 January 2006, 15:04 UTC") }

func stamp(t time.Time) string { return t.UTC().Format(time.RFC3339) }

func marshal(v any) []byte {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		// Every value marshalled here is built from strings, numbers
		// and times.
		panic(err)
	}
	return append(b, '\n')
}

func plural(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return fmt.Sprintf("%d %s", n, many)
}

// cell makes text safe to put in one cell of a Markdown table.
func cell(s string) string {
	s = strings.Join(strings.Fields(s), " ")
	return strings.NewReplacer("|", "\\|", "<", "&lt;", ">", "&gt;").Replace(s)
}

func readme(in Input, items []item, bom bool) string {
	open := 0
	for _, it := range items {
		if it.open {
			open++
		}
	}
	var b strings.Builder
	fmt.Fprintf(&b, "# Papers for auditors and regulators\n\nWritten by %s on %s, from a scan that found %s.\n\n", firstOf(in.Tool, "Krino"), when(in.Now), plural(open, "vulnerability", "vulnerabilities"))
	b.WriteString(`| Folder | What is in it | Who it is for |
|---|---|---|
| ` + "`fedramp/`" + ` | A monthly vulnerability report in FedRAMP's published format, and the same for people to read | A cloud provider holding or seeking a FedRAMP certification |
| ` + "`eu-cra/`" + ` | Drafts of the notices the Cyber Resilience Act requires for an exploited vulnerability | A manufacturer selling a product with software in the European Union |
| ` + "`pci-dss/`" + ` | What this scan shows for each PCI DSS requirement it bears on | An organisation preparing for a PCI DSS assessment |
`)
	if bom {
		b.WriteString("| `bill-of-materials/` | Everything the scan found installed, as CycloneDX 1.6 and as SPDX 2.3 | Anyone who asks what the findings were measured against; the Cyber Resilience Act asks a manufacturer to keep one |\n")
	}
	b.WriteString(`
## Read this before sending anything

These are drafts. Krino filled in what a scan can know: what was found, in
which software, when it was first found, and what public sources say about
it. It left empty what only your organisation can decide, and each paper
says which parts those are.

- Krino does not send anything to FedRAMP, ENISA, a national authority or an
  assessor. A person reads each paper, completes it and sends it.
- A vulnerability being in an image is not proof that it can be exploited
  there. Each framework asks you to evaluate that, and none accepts a
  scanner's word for it.
- The scan covers the images it was pointed at. It says nothing about
  systems it did not look at.
- The rules these papers follow change. Each paper names the version it was
  written against. Check that it is still the current one.
`)
	return b.String()
}
