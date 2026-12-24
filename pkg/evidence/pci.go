package evidence

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/radmike78/scanner/pkg/asset"
	"github.com/radmike78/scanner/pkg/finding"
)

// PCIVersion is the version of the standard the summary is written to.
const PCIVersion = "PCI DSS v4.0.1 (June 2024)"

// pciPart is what the scan shows for one requirement.
type pciPart struct {
	Requirement string `json:"requirement"`
	// Asks is the requirement in Krino's own words. It is a summary to
	// find your way by, not the standard's wording.
	Asks  string   `json:"what_it_asks_in_short"`
	Shows []string `json:"what_this_scan_shows"`
	// Not is what an assessor will also want, that a scan cannot give.
	Not []string `json:"what_it_does_not_show"`
}

func pci(in Input, items []item, since time.Time) []File {
	bySev := map[finding.Severity]int{}
	var open, critFix, critOld, gone []item
	exploited, accepted, withFix := 0, 0, 0
	for _, it := range items {
		switch {
		case it.open && it.risk != nil:
			accepted++
		case it.open:
			open = append(open, it)
			bySev[it.f.Severity]++
			if it.f.Threat.Exploited() {
				exploited++
			}
			if it.hasFix {
				withFix++
				if it.f.Severity == finding.SeverityCritical {
					critFix = append(critFix, it)
					if in.Now.Sub(it.seen.DetectedAt) > 30*24*time.Hour {
						critOld = append(critOld, it)
					}
				}
			}
		case !it.seen.GoneAt.IsZero() && !it.seen.GoneAt.Before(since):
			gone = append(gone, it)
		}
	}
	images, components, secrets, harm := 0, 0, 0, 0
	kinds := map[string]int{}
	var inventory []string
	if in.Graph != nil {
		for _, a := range in.Graph.Assets {
			if a.Kind != asset.KindContainerImage {
				continue
			}
			images++
			components += len(a.Packages)
			for _, p := range a.Packages {
				kind := "other"
				if rest, ok := strings.CutPrefix(p.PURL, "pkg:"); ok {
					kind, _, _ = strings.Cut(rest, "/")
				}
				kinds[kind]++
			}
			inventory = append(inventory, fmt.Sprintf("%s: %s", a.Name, plural(len(a.Packages), "component", "components")))
			if a.Facts != nil {
				secrets += len(a.Facts.Secrets)
				harm += len(a.Facts.Suspicious)
			}
		}
	}
	sort.Strings(inventory)
	var kindList []string
	for k, n := range kinds {
		kindList = append(kindList, fmt.Sprintf("%d %s", n, k))
	}
	sort.Strings(kindList)
	var data []string
	for _, s := range in.Feeds {
		if !s.LastSuccess.IsZero() {
			data = append(data, fmt.Sprintf("%s, fetched %s", s.SourceID, day(s.LastSuccess)))
		}
	}
	sort.Strings(data)
	sev := fmt.Sprintf("%d critical, %d high, %d medium, %d low, %d not rated", bySev[finding.SeverityCritical], bySev[finding.SeverityHigh], bySev[finding.SeverityMedium], bySev[finding.SeverityLow],
		bySev[finding.SeverityUnknown]+bySev[finding.SeverityNone]+bySev[""])
	other := len(open) - bySev[finding.SeverityCritical] - bySev[finding.SeverityHigh]

	parts := []pciPart{
		{"6.3.1", "Find security vulnerabilities using recognised sources, and give each a risk ranking of your own that singles out at least the high-risk and critical ones.",
			[]string{
				fmt.Sprintf("%s open in the software scanned: %s. These are the ratings of the scanner's sources, not your ranking.", plural(len(open), "vulnerability", "vulnerabilities"), sev),
				fmt.Sprintf("%d of them listed as exploited by CISA or the EU Vulnerability Database.", exploited),
				"Sources used: " + firstOf(strings.Join(data, "; "), "not recorded in this scan") + ".",
			},
			[]string{"Your process for watching for new vulnerabilities.", "Your own risk ranking. The standard does not require you to take a source's rating as yours.", "The standard says this requirement is not met by scanning alone."}},
		{"6.3.2", "Keep an inventory of your own software and of the third-party components built into it.",
			[]string{
				fmt.Sprintf("%s in %s: %s.", plural(components, "software component", "software components"), plural(images, "image", "images"), firstOf(strings.Join(kindList, ", "), "none")),
				strings.Join(inventory, ". ") + ".",
				"The full list, with versions, is in the scan file this pack was written from.",
			},
			[]string{"That the inventory covers all software in scope, not only these images.", "That it is kept up to date and used."}},
		{"6.3.3", "Install patches for critical vulnerabilities within one month of release, and others within a time you set.",
			[]string{
				fmt.Sprintf("%s with a fix published and not yet taken, of which %d rated critical by the scanner's sources.", plural(withFix, "open vulnerability", "open vulnerabilities"), len(critFix)),
				fmt.Sprintf("%d of those critical ones were first found by Krino more than 30 days ago%s", len(critOld), listIDs(critOld)),
				"Krino counts from when it first found each one. The requirement counts from the release of the patch, which is the same day or earlier.",
			},
			[]string{"What is deployed. A fixed image that has not been rolled out fixes nothing.", "The timeframes you have set for vulnerabilities that are not critical."}},
		{"11.3.1", "Scan internally at least every three months, resolve high-risk and critical vulnerabilities, rescan to confirm, keep the tool's data current, and have it done by qualified, independent people.",
			[]string{
				fmt.Sprintf("A scan dated %s, of %s.", when(in.Now), plural(images, "image", "images")),
				fmt.Sprintf("%d critical and %d high open, by the scanner's sources. %d accepted for now, each with a reason, an owner and an end date.", bySev[finding.SeverityCritical], bySev[finding.SeverityHigh], accepted),
				fmt.Sprintf("%s found by an earlier scan and no longer found by this one, since %s. That is the rescan confirming the fix.", plural(len(gone), "vulnerability", "vulnerabilities"), day(since)),
				"The vulnerability data was current: " + firstOf(strings.Join(data, "; "), "dates not recorded in this scan") + ".",
			},
			[]string{"Scans of running systems. An image scan covers what is in the image, not hosts, networks or what changed after it started.", "Who ran the scan, their qualification and their independence.", "A year of scan and rescan reports. Keep each pack."}},
		{"11.3.1.1", "Deal with the remaining vulnerabilities according to your own targeted risk analysis.",
			[]string{fmt.Sprintf("%s rated below high by the scanner's sources.", plural(other, "open vulnerability", "open vulnerabilities"))},
			[]string{"The targeted risk analysis itself (12.3.1), and how often it says these are to be addressed."}},
		{"11.3.1.2", "Scan with credentials, and document the systems that cannot accept them.",
			[]string{"An image scan reads every file in the image directly. It does not log in to anything. The standard names containers among the systems that may not accept credentials."},
			[]string{"Your document listing which systems are scanned this way, and why."}},
		{"11.3.1.3", "Scan again after any significant change.",
			[]string{"This scan is dated, and names each image by its digest, so it can be matched to a change record."},
			[]string{"The change record, and that a scan followed each significant change."}},
		{"8.6.2", "Keep passwords for application and system accounts out of scripts, configuration files and source code.",
			[]string{fmt.Sprintf("%s found left in the images scanned. The report lists where each is, never its value.", plural(secrets, "credential", "credentials"))},
			[]string{"Source code and scripts outside the images.", "Whether a credential that was found is still in use. Treat each as exposed until it is changed."}},
		{"5.2 and 5.3", "Protect systems against malware, and keep that protection active.",
			[]string{fmt.Sprintf("%s in the images that something was put there to do harm. Krino looks for a small set of known signs. It is not anti-malware software.", plural(harm, "sign", "signs"))},
			[]string{"Anti-malware on the systems themselves. This does not stand in for it."}},
	}

	var b strings.Builder
	fmt.Fprintf(&b, "# PCI DSS: what this scan shows\n\nWritten to %s, from a scan dated %s.\n\n", PCIVersion, when(in.Now))
	b.WriteString(`This is evidence to bring to an assessment. It is not an assessment, and it
does not say that any requirement is met. The summaries of the requirements
are in Krino's words: check each against your copy of the standard.

`)
	for _, p := range parts {
		fmt.Fprintf(&b, "## %s\n\n%s\n\n**What this scan shows**\n\n", p.Requirement, p.Asks)
		for _, s := range p.Shows {
			if strings.TrimSpace(strings.Trim(s, ".")) != "" {
				b.WriteString("- " + s + "\n")
			}
		}
		b.WriteString("\n**What an assessor will also want**\n\n")
		for _, s := range p.Not {
			b.WriteString("- " + s + "\n")
		}
		b.WriteString("\n")
	}
	b.WriteString(`## What this cannot be used for

- **11.3.2, external scans.** Those must be done by a PCI SSC Approved
  Scanning Vendor. Krino is not one, and nothing here counts towards it.
- **6.4.3 and 11.6.1.** Those are about scripts on payment pages in the
  customer's browser. An image scan does not look at them.
- **11.4, penetration testing.** A scan is not a penetration test.
`)
	return []File{
		{"evidence.md", []byte(b.String())},
		{"evidence.json", marshal(map[string]any{"written_to": PCIVersion, "scan_dated": stamp(in.Now), "requirements": parts,
			"not_usable_for": []string{"11.3.2 (external scans by an Approved Scanning Vendor)", "6.4.3 and 11.6.1 (payment page scripts)", "11.4 (penetration testing)"}})},
	}
}

// listIDs names a few vulnerabilities, for a sentence.
func listIDs(items []item) string {
	if len(items) == 0 {
		return "."
	}
	var ids []string
	for _, it := range items {
		ids = append(ids, it.seen.Vulnerability)
	}
	ids = uniq(ids)
	if len(ids) > 6 {
		return fmt.Sprintf(": %s and %d more.", strings.Join(ids[:6], ", "), len(ids)-6)
	}
	return ": " + strings.Join(ids, ", ") + "."
}
