package evidence

import (
	"fmt"
	"sort"
	"strings"
	"time"
)

// CRAFields is the version of ENISA's field list the drafts are laid out
// to. The reporting platform is a web form with no upload and no API, so
// a draft is something to copy from, field by field.
const CRAFields = "ENISA CRA Single Reporting Platform glossary, version 1.8 of 21 December 2026"

// needsYou marks a field only the manufacturer can fill in.
const needsYou = "FOR YOU TO FILL IN"

// craField is one field of the platform's form.
type craField struct {
	// Number and Name are the platform's own.
	Number string `json:"field"`
	Name   string `json:"name"`
	// Stage is the notice it is first needed for: early warning, 72-hour
	// notification or final report.
	Stage string `json:"needed_for"`
	Value string `json:"value"`
	// Yours is true when Krino cannot know the answer.
	Yours bool `json:"for_you_to_fill_in,omitempty"`
}

type craDraft struct {
	Vulnerability string   `json:"vulnerability"`
	EUVD          string   `json:"euvd_id,omitempty"`
	Why           []string `json:"why_this_draft_exists"`
	Aware         string   `json:"became_aware,omitempty"`
	// Deadlines are worked out only from a time the manufacturer gave.
	Deadlines []string   `json:"deadlines,omitempty"`
	Fields    []craField `json:"fields"`
}

// cra writes a draft for each vulnerability that public sources list as
// exploited. Such a listing is a reason to assess at once. It is not, by
// itself, the manufacturer becoming aware that its own product is being
// exploited, and the drafts say so.
func cra(in Input, items []item) []File {
	type group struct {
		id    string
		items []item
	}
	groups := map[string]*group{}
	var order []string
	for _, it := range items {
		if !it.open || it.risk != nil || !it.f.Threat.Exploited() {
			continue
		}
		g := groups[it.seen.Vulnerability]
		if g == nil {
			g = &group{id: it.seen.Vulnerability}
			groups[g.id] = g
			order = append(order, g.id)
		}
		g.items = append(g.items, it)
	}
	sort.Strings(order)

	var drafts []craDraft
	var b strings.Builder
	fmt.Fprintf(&b, "# Cyber Resilience Act: draft notices\n\nRegulation (EU) 2024/2847, Article 14. The reporting duty has applied since 11 September 2026. Fields follow the %s.\n\n", CRAFields)
	b.WriteString(`## Before you use these

- **A scan result is not a duty to report.** The duty is to report a
  vulnerability in your product that is being **actively exploited**: one
  with reliable evidence that someone has exploited it without the
  owner's permission (Article 3(42)).
- **A listing is a reason to assess, at once.** Krino writes a draft when
  CISA or the EU Vulnerability Database lists a vulnerability as exploited
  somewhere. Neither the Regulation nor the Commission's guidance says that
  such a listing makes you aware. The guidance says you are aware when,
  after an initial assessment, you have a reasonable degree of certainty
  that the vulnerability in your product is being exploited.
- **A component flaw that cannot be exploited in your product is not
  reportable**, for example when the vulnerable code cannot be reached.
  You may still report it voluntarily (Article 15).
- **The clock runs from when you became aware**, not from the scan.
- **Krino sends nothing.** Reports go through ENISA's Single Reporting
  Platform, to the coordinating CSIRT and ENISA at once. It is a web form:
  copy each field across.

## The three notices

| Notice | When | What it must contain |
|---|---|---|
| Early warning | Within 24 hours of becoming aware | The Member States where you know the product is available |
| Vulnerability notification | Within 72 hours of becoming aware | General information about the product, the general nature of the exploit and the vulnerability, measures taken, measures users can take, and how sensitive you consider the information |
| Final report | No later than 14 days after a corrective or mitigating measure is available | A description of the vulnerability with its severity and impact, what is known of who is exploiting it, and details of the security update or other measure |

You must also tell the users affected, and where appropriate all users,
about the vulnerability and what they can do (Article 14(8)).

`)
	if len(order) == 0 {
		b.WriteString("## Nothing to draft\n\nNone of the vulnerabilities this scan found is listed as exploited by CISA or the EU Vulnerability Database. That is not proof that none is being exploited: it is what those two lists said when the scan's data was fetched.\n")
	}
	for _, id := range order {
		g := groups[id]
		first := g.items[0]
		t := first.f.Threat
		d := craDraft{Vulnerability: id, EUVD: t.EUVDID}
		if t.KEV {
			line := "CISA's catalogue of known exploited vulnerabilities lists it"
			if !t.KEVAddedAt.IsZero() {
				line += ", added " + day(t.KEVAddedAt)
			}
			d.Why = append(d.Why, line+".")
		}
		if t.EUExploited {
			line := "The EU Vulnerability Database lists it as exploited"
			if !t.EUExploitedAt.IsZero() {
				line += " since " + day(t.EUExploitedAt)
			}
			d.Why = append(d.Why, line+".")
		}
		var places, components, fixes []string
		for _, it := range g.items {
			places = append(places, it.place())
			if it.seen.Package != "" {
				components = append(components, it.seen.Package)
			}
			if it.hasFix {
				fixes = append(fixes, fmt.Sprintf("%s: update to %s", it.seen.Package, it.f.FixedVersion))
			}
		}
		components, fixes = uniq(components), uniq(fixes)
		product, version := in.Product, in.ProductVersion
		guessed := product == ""
		if guessed {
			product = shown(first.seen.Where)
			if i := strings.LastIndex(first.image, ":"); i > strings.LastIndex(first.image, "/") && !strings.Contains(first.image[i:], "@") {
				version = first.image[i+1:]
			}
		}
		productNote := ""
		if guessed {
			productNote = " (taken from the image's name: replace it with the name the product is sold under)"
		}
		general := fmt.Sprintf("%s is present in %s.", id, strings.Join(places, "; "))
		if first.seen.Description != "" {
			general += " Public description: " + first.seen.Description
		}
		measure := "No fix has been published for the affected component."
		if len(fixes) > 0 {
			measure = "A fixed version of the affected component is published. " + strings.Join(fixes, ". ") + ". The product must be rebuilt with it and released."
		}
		sev := "The scanner's sources rate it " + firstOf(string(first.f.Severity), "without a rating")
		if t.CVSSBase > 0 {
			sev += fmt.Sprintf(", CVSS %.1f", t.CVSSBase)
		}
		if v := firstOf(t.CVSSVector, t.CVSSv4Vector); v != "" {
			sev += " (" + v + ")"
		}
		field := func(n, name, stage, value string) craField { return craField{n, name, stage, value, false} }
		yours := func(n, name, stage, hint string) craField {
			return craField{n, name, stage, needsYou + ": " + hint, true}
		}
		const ew, nt, fr = "early warning", "72-hour notification", "final report"
		d.Fields = []craField{
			field("1", "Notification type", ew, "Actively exploited vulnerability"),
			field("2", "Title", ew, clip(fmt.Sprintf("%s in %s", id, product), 255)),
			field("3", "Summary", ew, clip(general, 4000)),
			yours("5", "Member States where product available", ew, "the Member States where you know the product has been made available"),
			field("6", "Product Name", ew, product+productNote),
			field("7", "Product Version", ew, version),
			field("12", "Component name", nt, firstOf(strings.Join(components, ", "), "not known")),
			yours("13", "Mitigating measure expected shortly", nt, "Yes, No, or Already exists"),
			yours("15", "Considered sensitivity of information", nt, "how sensitive you consider what you are notifying"),
			yours("16", "Corrective or mitigating measures taken", fr, "what you have done"),
			yours("17", "Corrective or mitigating measures that users can take", fr, "what your users can do"),
			field("v19", "CVE ID", ew, onlyIf(strings.HasPrefix(id, "CVE-"), id)),
			field("v20", "EUVD ID", ew, t.EUVDID),
			field("v21", "General information", nt, clip(general, 4000)),
			yours("v22", "Date when corrective or mitigating measure has been available", fr, "the date your own update or mitigation became available to users"),
			field("v23", "Details about the security update/corrective measure available", fr, measure),
			field("v24", "Description of the severity of the vulnerability", fr, sev+". This is the rating of the flaw in general. Say how severe it is in your product."),
			yours("v25", "Description of the impact of the vulnerability", fr, "what exploitation means for your product and its users"),
			yours("v26", "Date and time when you become aware of the Actively Exploited Vulnerability", ew, "in UTC. The time you became aware, not the time of the scan"),
			yours("v27", "Malicious actor that has exploited/is exploiting the vulnerability", fr, "if you know. At most 100 characters"),
		}
		if version == "" {
			d.Fields[5] = yours("7", "Product Version", ew, "the affected versions")
		}
		if at, ok := in.Aware[id]; ok && !at.IsZero() {
			d.Aware = stamp(at)
			for i := range d.Fields {
				if d.Fields[i].Number == "v26" {
					d.Fields[i].Value, d.Fields[i].Yours = when(at)+" (as you gave it)", false
				}
			}
			d.Deadlines = []string{
				"Early warning by " + when(at.Add(24*time.Hour)) + late(in.Now, at.Add(24*time.Hour)),
				"Vulnerability notification by " + when(at.Add(72*time.Hour)) + late(in.Now, at.Add(72*time.Hour)),
				"Final report no later than 14 days after a corrective or mitigating measure is available",
			}
		}
		drafts = append(drafts, d)

		fmt.Fprintf(&b, "## %s\n\n", id)
		for _, w := range d.Why {
			b.WriteString("- " + w + "\n")
		}
		fmt.Fprintf(&b, "- Found in: %s.\n", strings.Join(places, "; "))
		if len(d.Deadlines) > 0 {
			fmt.Fprintf(&b, "- You recorded that you became aware on %s.\n", when(in.Aware[id]))
			for _, dl := range d.Deadlines {
				b.WriteString("  - " + dl + "\n")
			}
		} else {
			b.WriteString("- No time of becoming aware is recorded, so no deadline is worked out. If your assessment finds it is being exploited in your product, `krino evidence --aware " + id + "=TIME` works them out.\n")
		}
		b.WriteString("\n| Field | Needed for | Draft |\n|---|---|---|\n")
		for _, f := range d.Fields {
			if f.Value == "" {
				continue
			}
			v := cell(f.Value)
			if f.Yours {
				v = "**" + v + "**"
			}
			fmt.Fprintf(&b, "| %s. %s | %s | %s |\n", f.Number, f.Name, f.Stage, v)
		}
		b.WriteString("\n")
	}
	b.WriteString(`## What a scan gives you towards Annex I, Part II

| Point | The requirement, in short | What the scan gives |
|---|---|---|
| 1 | Identify and document the vulnerabilities and components in the product | The list of software found in each image, and the vulnerabilities in it. This is not a software bill of materials in a standard format |
| 2 | Address and remediate vulnerabilities without delay | Which vulnerabilities have a fix published, and the smallest change that takes it |
| 3 | Test and review the product's security regularly | A dated scan. Repeated scans show it is regular |
| 4 | Once an update is available, disclose the fixed vulnerabilities | The identifiers, severity and affected software to draw on |
| 5 to 8 | A disclosure policy, a contact address, secure and free distribution of updates | Nothing. These are your processes |
`)
	files := []File{{"draft-notices.md", []byte(b.String())}}
	if drafts == nil {
		drafts = []craDraft{}
	}
	files = append(files, File{"draft-notices.json", marshal(map[string]any{"written_against": CRAFields, "regulation": "Regulation (EU) 2024/2847, Article 14", "drafts": drafts})})
	return files
}

func late(now, due time.Time) string {
	if now.After(due) {
		return " (this has passed)"
	}
	return ""
}

func onlyIf(ok bool, v string) string {
	if ok {
		return v
	}
	return ""
}

func clip(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n-3] + "..."
}

func uniq(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, v := range in {
		if !seen[v] {
			seen[v] = true
			out = append(out, v)
		}
	}
	return out
}
