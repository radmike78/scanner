package evidence

import (
	"fmt"
	"sort"
	"strings"
	"time"
)

// FedRAMPRules is the release of FedRAMP's rules these papers follow, and
// FedRAMPSchema the dated set of report formats published with it.
const (
	FedRAMPRules  = "FedRAMP Consolidated Rules for 2026, release CR26.v33 of 3 December 2026"
	FedRAMPSchema = "2026-06-24"
	schemaBase    = "https://fedramp.gov/schemas/"
	// NoPackageURI stands where the provider's own address must go.
	NoPackageURI = "urn:replace-this:with-the-address-of-your-certification-package-overview"
)

// mitigate is rule VDR-TFR-PVR: how long after evaluation a provider
// should take to reduce a vulnerability, by class and impact rating. The
// three figures are for a vulnerability that is likely exploitable and
// reachable from the internet, likely exploitable and not reachable, and
// not likely exploitable. Ratings 0 and 1 have no timeframe.
var mitigate = map[string]map[int][3]time.Duration{
	"b": {5: days(4, 8, 32), 4: days(8, 32, 64), 3: days(32, 64, 192), 2: days(96, 160, 192)},
	"c": {5: days(2, 4, 16), 4: days(4, 8, 64), 3: days(16, 32, 128), 2: days(48, 128, 192)},
	"d": {5: {12 * time.Hour, 24 * time.Hour, 8 * 24 * time.Hour}, 4: days(2, 8, 32), 3: days(8, 16, 64), 2: days(24, 96, 192)},
}

// evaluate is rule VER-TFR-EVU: how long after detection a provider
// should take to evaluate a vulnerability.
var evaluate = map[string]time.Duration{"b": 7 * 24 * time.Hour, "c": 5 * 24 * time.Hour, "d": 2 * 24 * time.Hour}

// acceptAfter is rule VER-TFR-MAV: a vulnerability not fully mitigated or
// remediated this long after evaluation must be categorised as accepted.
const acceptAfter = 192 * 24 * time.Hour

func days(a, b, c int) [3]time.Duration {
	d := 24 * time.Hour
	return [3]time.Duration{time.Duration(a) * d, time.Duration(b) * d, time.Duration(c) * d}
}

// The shapes below are FedRAMP's, field for field.
type detail struct {
	ID          string     `json:"providerTrackingId"`
	Detection   detection  `json:"detection"`
	Description string     `json:"vulnerabilityDescription"`
	Impact      string     `json:"potentialAgencyImpact,omitempty"`
	EvaluatedAt string     `json:"evaluationCompletedAt,omitempty"`
	Reachable   *bool      `json:"isInternetReachable,omitempty"`
	Exploitable *bool      `json:"isLikelyExploitable,omitempty"`
	Rating      *int       `json:"currentRating,omitempty"`
	Next        *reduction `json:"projectedNextReduction,omitempty"`
	Overdue     *overdue   `json:"overdueStatus,omitempty"`
	More        string     `json:"supplementaryRiskInformation,omitempty"`
	Disposition string     `json:"finalDisposition,omitempty"`
}

type detection struct {
	At     string `json:"detectedAt"`
	Source string `json:"detectionSource"`
}

type reduction struct {
	At     string `json:"estimatedAt"`
	Rating int    `json:"targetRating"`
}

type overdue struct {
	Is  bool   `json:"isOverdue"`
	Why string `json:"explanation,omitempty"`
}

type period struct {
	From string `json:"from"`
	To   string `json:"to"`
}

type acceptedInfo struct {
	Detail    detail `json:"vulnerabilityDetail"`
	Rationale string `json:"acceptanceRationale"`
}

// due works out, for an open vulnerability, the date FedRAMP's rules point
// to and whether it has passed. It answers only from what the provider has
// recorded: without a class there is no date.
func due(it item, class string, now time.Time) (at time.Time, what string, late bool) {
	if class == "" {
		return time.Time{}, "", false
	}
	if !it.eval.Done() {
		at = it.seen.DetectedAt.Add(evaluate[class])
		return at, "evaluation", now.After(at)
	}
	col := 2
	if *it.eval.LikelyExploitable {
		col = 1
		if *it.eval.InternetReachable {
			col = 0
		}
	}
	frames, ok := mitigate[class][*it.eval.Rating]
	if !ok {
		return time.Time{}, "", false
	}
	at = it.eval.At.Add(frames[col])
	return at, "reduction", now.After(at)
}

func (it item) detail(in Input) detail {
	d := detail{ID: it.id, Detection: detection{At: stamp(it.seen.DetectedAt), Source: firstOf(in.Tool, "Krino") + " image scan"}}
	d.Description = it.seen.Vulnerability + " in " + it.place()
	if it.seen.Description != "" {
		d.Description += ": " + it.seen.Description
	}
	e := it.eval
	d.Impact, d.Reachable, d.Exploitable, d.Rating = e.Impact, e.InternetReachable, e.LikelyExploitable, e.Rating
	if e.Done() {
		d.EvaluatedAt = stamp(e.At)
	}
	if !e.NextAt.IsZero() && e.NextRating != nil {
		d.Next = &reduction{stamp(e.NextAt), *e.NextRating}
	}
	switch {
	case !it.open && !it.seen.GoneAt.IsZero():
		d.Disposition = "Remediated"
	case e.Disposition != "":
		d.Disposition = e.Disposition
	}
	if it.open && d.Disposition == "" && it.risk == nil {
		if at, what, late := due(it, in.Class, in.Now); what != "" {
			o := &overdue{Is: late}
			if late {
				switch what {
				case "evaluation":
					o.Why = fmt.Sprintf("Not evaluated within %d days of detection, the time VER-TFR-EVU gives a Class %s provider. It was due on %s.", int(evaluate[in.Class].Hours()/24), strings.ToUpper(in.Class), day(at))
				default:
					o.Why = fmt.Sprintf("Not reduced within the time VDR-TFR-PVR gives a Class %s provider for a vulnerability rated N%d. It was due on %s.", strings.ToUpper(in.Class), *e.Rating, day(at))
				}
				if e.Note != "" {
					o.Why += " " + e.Note
				}
			}
			d.Overdue = o
		}
	}
	more := it.known()
	if it.open && !e.Done() {
		more = append(more, "The provider has not yet recorded its evaluation: whether it is likely exploitable, whether it is reachable from the internet, and its impact rating.")
	}
	if e.Note != "" && (d.Overdue == nil || !d.Overdue.Is) {
		more = append(more, e.Note)
	}
	d.More = strings.Join(more, " ")
	return d
}

// fedramp writes the three reports FedRAMP publishes a format for, the
// monthly report for people, and a sheet for recording evaluations.
func fedramp(in Input, items []item, since time.Time) ([]File, error) {
	uri := in.PackageURI
	if uri == "" {
		uri = NoPackageURI
	}
	var active, reported []detail
	var accepted []acceptedInfo
	var open, gone []item
	todo := map[string]any{}
	for _, it := range items {
		switch {
		case it.open && it.risk != nil:
			r := it.risk
			why := fmt.Sprintf("%s Owner: %s. Accepted by %s on %s, until %s.", strings.TrimSpace(r.Reason), r.Owner, firstOf(r.By, "not recorded"), day(r.At), day(r.Until))
			accepted = append(accepted, acceptedInfo{it.detail(in), why})
		case it.open:
			d := it.detail(in)
			active, reported, open = append(active, d), append(reported, d), append(open, it)
			if !it.eval.Done() {
				todo[it.id] = map[string]any{
					"vulnerability": it.seen.Vulnerability, "where": it.place(), "what_public_sources_say": strings.Join(it.known(), " "),
					"evaluated_at": "", "likely_exploitable": nil, "internet_reachable": nil, "rating": nil, "potential_agency_impact": "", "note": "",
				}
			}
		case !it.seen.GoneAt.IsZero() && !it.seen.GoneAt.Before(since):
			// No longer detected, and that happened in this period.
			reported, gone = append(reported, it.detail(in)), append(gone, it)
		}
	}
	if active == nil {
		active = []detail{}
	}
	if reported == nil {
		reported = []detail{}
	}
	if accepted == nil {
		accepted = []acceptedInfo{}
	}
	p := period{stamp(since), stamp(in.Now)}
	files := []File{
		{"vulnerability-detail-report.json", marshal(map[string]any{
			"$schema": schemaBase + "fedramp-vulnerability-detail-report-schema-" + FedRAMPSchema + ".json", "certificationPackageOverviewUri": uri, "reportPeriod": p, "vulnerabilities": reported})},
		{"accepted-vulnerability-info.json", marshal(map[string]any{
			"$schema": schemaBase + "fedramp-accepted-vulnerability-info-schema-" + FedRAMPSchema + ".json", "certificationPackageOverviewUri": uri, "reportPeriod": p, "acceptedVulnerabilities": accepted})},
		{"historical-ver-activity.json", marshal(map[string]any{
			"$schema": schemaBase + "fedramp-historical-ver-activity-schema-" + FedRAMPSchema + ".json", "certificationPackageOverviewUri": uri, "generatedAt": stamp(in.Now), "activeVulnerabilities": active, "acceptedVulnerabilities": accepted})},
		{"monthly-report.md", []byte(fedrampText(in, open, gone, accepted, since))},
	}
	if len(todo) > 0 {
		files = append(files, File{"evaluations-to-fill-in.json", marshal(todo)})
	}
	return files, nil
}

func fedrampText(in Input, open, gone []item, accepted []acceptedInfo, since time.Time) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# Vulnerability detection and response report\n\nPeriod: %s to %s. Written against the %s.\n\n", when(since), when(in.Now), FedRAMPRules)
	var fresh, unevaluated, overdueNow, long, kev []item
	for _, it := range open {
		if !it.seen.DetectedAt.Before(since) {
			fresh = append(fresh, it)
		}
		if !it.eval.Done() {
			unevaluated = append(unevaluated, it)
		} else if in.Now.Sub(it.eval.At) > acceptAfter && it.eval.Disposition != "Fully Mitigated" {
			long = append(long, it)
		}
		if _, _, isLate := due(it, in.Class, in.Now); isLate && it.eval.Disposition == "" {
			overdueNow = append(overdueNow, it)
		}
		if it.f.Threat.KEV {
			kev = append(kev, it)
		}
	}
	b.WriteString("## Summary\n\n| | |\n|---|---|\n")
	fmt.Fprintf(&b, "| Detected in this period | %d |\n| No longer detected, so remediated, in this period | %d |\n| Open now | %d |\n| Of those, not yet evaluated by the provider | %d |\n| Accepted, with a reason, an owner and an end date | %d |\n",
		len(fresh), len(gone), len(open), len(unevaluated), len(accepted))
	if in.Class != "" {
		fmt.Fprintf(&b, "| Past the time the rules give a Class %s provider | %d |\n", strings.ToUpper(in.Class), len(overdueNow))
	}
	fmt.Fprintf(&b, "| In CISA's catalogue of exploited vulnerabilities | %d |\n\n", len(kev))

	b.WriteString("## What needs a decision\n\n")
	said := false
	if in.PackageURI == "" {
		said = true
		b.WriteString("- **The reports do not yet name your certification package.** Each JSON file carries a placeholder where the address of your Certification Package Overview goes. `krino evidence --fedramp-package-uri ADDRESS` fills it in.\n")
	}
	if in.Class == "" {
		said = true
		b.WriteString("- **No certification class was given**, so nothing here is measured against a timeframe. `krino evidence --fedramp-class` takes `b`, `c` or `d`.\n")
	}
	if n := len(unevaluated); n > 0 {
		said = true
		fmt.Fprintf(&b, "- **%s not evaluated.** FedRAMP asks the provider to decide, for each one, whether it is likely exploitable (VER-EVA-ELX), whether it is reachable from the internet (VER-EVA-EIR), and how much it could harm an agency (VER-EVA-EPA). Krino does not decide these. Record them in `evaluations-to-fill-in.json` and give the file to `krino evidence --evaluations`, or upload it in the console under Administration, Settings.", plural(n, "vulnerability is", "vulnerabilities are"))
		if in.Class != "" {
			fmt.Fprintf(&b, " A Class %s provider should evaluate within %d days of detection (VER-TFR-EVU).", strings.ToUpper(in.Class), int(evaluate[in.Class].Hours()/24))
		}
		b.WriteString("\n")
	}
	if n := len(long); n > 0 {
		said = true
		fmt.Fprintf(&b, "- **%s been open more than 192 days since evaluation.** VER-TFR-MAV requires each to be categorised as an accepted vulnerability, with an explanation. Krino has not moved them: accepting a risk is a decision for a person.\n", plural(n, "vulnerability has", "vulnerabilities have"))
	}
	if n := len(kev); n > 0 {
		said = true
		fmt.Fprintf(&b, "- **%s in CISA's catalogue of exploited vulnerabilities.** VDR-TFR-KEV asks for these to be remediated by the catalogue's due date, even when fully mitigated.\n", plural(n, "open vulnerability is", "open vulnerabilities are"))
	}
	if !said {
		b.WriteString("Nothing. Every open vulnerability has been evaluated and none is past its time.\n")
	}

	list := func(title string, rows []item, limit int) {
		if len(rows) == 0 {
			return
		}
		fmt.Fprintf(&b, "\n## %s\n\n| Tracking number | Vulnerability | Where | Detected | Evaluation | Due |\n|---|---|---|---|---|---|\n", title)
		for i, it := range rows {
			if i == limit {
				fmt.Fprintf(&b, "\n%d more are in `vulnerability-detail-report.json`.\n", len(rows)-limit)
				break
			}
			ev := "Not evaluated"
			if it.eval.Done() {
				ev = fmt.Sprintf("N%d, %s, %s", *it.eval.Rating, yes(*it.eval.LikelyExploitable, "likely exploitable", "not likely exploitable"), yes(*it.eval.InternetReachable, "internet-reachable", "not internet-reachable"))
			}
			dueText := ""
			if at, what, isLate := due(it, in.Class, in.Now); what != "" {
				dueText = what + " by " + day(at)
				if isLate {
					dueText += " (past)"
				}
			}
			if it.f.Threat.KEV && !it.f.Threat.KEVDueAt.IsZero() {
				if dueText != "" {
					dueText += "; "
				}
				dueText += "CISA's due date " + day(it.f.Threat.KEVDueAt) + late(in.Now, it.f.Threat.KEVDueAt)
			}
			fmt.Fprintf(&b, "| %s | %s | %s | %s | %s | %s |\n", it.id, cell(it.seen.Vulnerability), cell(it.place()), day(it.seen.DetectedAt), ev, dueText)
		}
	}
	// Most pressing first: exploited, then past their time, then oldest,
	// then most severe.
	sort.SliceStable(open, func(i, j int) bool {
		a, c := open[i], open[j]
		if a.f.Threat.Exploited() != c.f.Threat.Exploited() {
			return a.f.Threat.Exploited()
		}
		_, _, la := due(a, in.Class, in.Now)
		_, _, lc := due(c, in.Class, in.Now)
		if la != lc {
			return la
		}
		if !a.seen.DetectedAt.Equal(c.seen.DetectedAt) {
			return a.seen.DetectedAt.Before(c.seen.DetectedAt)
		}
		return rank(a.f.Severity) < rank(c.f.Severity)
	})
	list("Open vulnerabilities", open, 50)
	if len(gone) > 0 {
		b.WriteString("\n## Remediated in this period\n\nA later scan of the same image no longer finds these.\n\n| Tracking number | Vulnerability | Where | Detected | No longer detected |\n|---|---|---|---|---|\n")
		for i, it := range gone {
			if i == 50 {
				fmt.Fprintf(&b, "\n%d more are in `vulnerability-detail-report.json`.\n", len(gone)-50)
				break
			}
			fmt.Fprintf(&b, "| %s | %s | %s | %s | %s |\n", it.id, cell(it.seen.Vulnerability), cell(it.place()), day(it.seen.DetectedAt), day(it.seen.GoneAt))
		}
	}
	if len(accepted) > 0 {
		b.WriteString("\n## Accepted vulnerabilities\n\n| Tracking number | Vulnerability | Why it is accepted |\n|---|---|---|\n")
		for _, a := range accepted {
			fmt.Fprintf(&b, "| %s | %s | %s |\n", a.Detail.ID, cell(strings.SplitN(a.Detail.Description, ":", 2)[0]), cell(a.Rationale))
		}
	}
	b.WriteString(`
## What this report is, and is not

- The three JSON files beside it follow the formats FedRAMP publishes for
  rules VER-RPT-VDT, VER-RPT-AVI and VER-TFR-MRH, dated ` + FedRAMPSchema + `. This
  page is the same information for people (VER-TFR-MHR).
- Krino filled in the tracking number, when and by what each vulnerability
  was detected, its description, and what public sources say. The
  evaluation is the provider's. Where none is recorded, those fields are
  left out, not guessed.
- "Remediated" means a later scan of the same image no longer found it.
- It covers the container images that were scanned. Vulnerabilities found
  by other means belong in the same report and are not here.
- It gives no detail that would help someone exploit a vulnerability
  (VER-RPT-NID). Check any note you add against the same rule.
- A report that is a sample must say so and must not show real
  vulnerabilities that are likely exploitable or internet-reachable
  (notice NTC-0017).
`)
	return b.String()
}

func yes(v bool, a, b string) string {
	if v {
		return a
	}
	return b
}
