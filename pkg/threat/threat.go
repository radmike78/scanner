// Package threat loads the exploitation intelligence that decides what to do
// first: CISA's Known Exploited Vulnerabilities catalogue and FIRST's EPSS
// scores.
//
// This data never finds anything. It is applied after matching, to rank what
// was already found, and keeping that boundary explicit is deliberate: a tool
// that lets ranking data influence detection ends up reporting things it cannot
// substantiate.
//
// Both sources load from a URL or from a file, because the environments that
// most need this are often the ones that cannot reach the internet — and an
// air-gapped cluster carrying the catalogue in on a USB stick should use the
// same code path as a laptop downloading it.
package threat

import (
	"compress/gzip"
	"context"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/radmike78/scanner/pkg/finding"
)

const (
	// KEVURL is CISA's catalogue of vulnerabilities known to be exploited.
	KEVURL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
	// EPSSURL is the current daily EPSS scoring.
	EPSSURL = "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz"
)

// Intel is the loaded exploitation data.
type Intel struct {
	// KEV maps a CVE to its catalogue entry.
	KEV map[string]KEVEntry
	// EPSS maps a CVE to its probability of exploitation in the next 30 days.
	EPSS map[string]float64
	// Loaded records which sources are actually present, so a report can say
	// that ranking was done without them rather than quietly ranking worse.
	Loaded []string
	// Missing records sources that could not be loaded, with the reason.
	Missing []string
}

// KEVEntry is one catalogue record.
type KEVEntry struct {
	CVE        string    `json:"cveID"`
	Vendor     string    `json:"vendorProject"`
	Product    string    `json:"product"`
	Name       string    `json:"vulnerabilityName"`
	DueDate    string    `json:"dueDate"`
	Ransomware string    `json:"knownRansomwareCampaignUse"`
	Added      time.Time `json:"-"`
}

// Load fetches both sources. Either may be a URL or a local path; an empty
// string means skip that source. Failure to load one is recorded and the other
// still applies, because ranking with EPSS alone beats ranking with neither.
func Load(ctx context.Context, kevSrc, epssSrc string) *Intel {
	in := &Intel{KEV: map[string]KEVEntry{}, EPSS: map[string]float64{}}

	if kevSrc != "" {
		if err := in.loadKEV(ctx, kevSrc); err != nil {
			in.Missing = append(in.Missing, fmt.Sprintf("CISA KEV (%s): %v", kevSrc, err))
		} else {
			in.Loaded = append(in.Loaded, fmt.Sprintf("CISA KEV (%d entries)", len(in.KEV)))
		}
	}
	if epssSrc != "" {
		if err := in.loadEPSS(ctx, epssSrc); err != nil {
			in.Missing = append(in.Missing, fmt.Sprintf("EPSS (%s): %v", epssSrc, err))
		} else {
			in.Loaded = append(in.Loaded, fmt.Sprintf("EPSS (%d scores)", len(in.EPSS)))
		}
	}
	return in
}

func (in *Intel) loadKEV(ctx context.Context, src string) error {
	rc, err := open(ctx, src)
	if err != nil {
		return err
	}
	defer rc.Close()

	var doc struct {
		Count           int        `json:"count"`
		Vulnerabilities []KEVEntry `json:"vulnerabilities"`
	}
	if err := json.NewDecoder(rc).Decode(&doc); err != nil {
		return err
	}
	if len(doc.Vulnerabilities) == 0 {
		return fmt.Errorf("catalogue contained no entries")
	}
	for _, v := range doc.Vulnerabilities {
		in.KEV[strings.ToUpper(v.CVE)] = v
	}
	return nil
}

func (in *Intel) loadEPSS(ctx context.Context, src string) error {
	rc, err := open(ctx, src)
	if err != nil {
		return err
	}
	defer rc.Close()

	var r io.Reader = rc
	if strings.HasSuffix(src, ".gz") {
		zr, err := gzip.NewReader(rc)
		if err != nil {
			return err
		}
		defer zr.Close()
		r = zr
	}

	cr := csv.NewReader(r)
	cr.FieldsPerRecord = -1
	cr.Comment = '#'
	for {
		rec, err := cr.Read()
		if err == io.EOF {
			break
		}
		if err != nil {
			return err
		}
		if len(rec) < 2 || !strings.HasPrefix(strings.ToUpper(rec[0]), "CVE-") {
			continue // header row, or a comment the reader kept
		}
		score, err := strconv.ParseFloat(rec[1], 64)
		if err != nil {
			continue
		}
		in.EPSS[strings.ToUpper(rec[0])] = score
	}
	if len(in.EPSS) == 0 {
		return fmt.Errorf("no scores parsed")
	}
	return nil
}

// open reads a URL or a file, so the offline path is the same path.
func open(ctx context.Context, src string) (io.ReadCloser, error) {
	if !strings.HasPrefix(src, "http://") && !strings.HasPrefix(src, "https://") {
		return os.Open(src)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, src, nil)
	if err != nil {
		return nil, err
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		resp.Body.Close()
		return nil, fmt.Errorf("%s", resp.Status)
	}
	return resp.Body, nil
}

// Apply attaches exploitation data to findings, in place on a copy. It never
// changes what was found, only what is known about it.
func (in *Intel) Apply(findings []finding.Finding) []finding.Finding {
	out := make([]finding.Finding, len(findings))
	copy(out, findings)
	for i := range out {
		cve := strings.ToUpper(out[i].RuleID)
		if entry, ok := in.KEV[cve]; ok {
			out[i].Threat.KEV = true
			if due, err := time.Parse("2006-01-02", entry.DueDate); err == nil {
				out[i].Threat.KEVDueAt = due
			}
			if out[i].Title == "" {
				out[i].Title = entry.Name
			}
		}
		if score, ok := in.EPSS[cve]; ok {
			out[i].Threat.EPSS = score
		}
	}
	return out
}

// Summary is a line for the top of a report, including what is missing.
func (in *Intel) Summary() string {
	if len(in.Loaded) == 0 {
		return "no exploitation data loaded: findings are ranked on severity, reachability and exposure alone, " +
			"which is weaker than this tool is capable of"
	}
	line := "exploitation data: " + strings.Join(in.Loaded, ", ")
	if len(in.Missing) > 0 {
		line += "; unavailable: " + strings.Join(in.Missing, ", ")
	}
	return line
}
