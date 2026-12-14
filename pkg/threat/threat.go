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
	"crypto/sha256"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/radmike78/scanner/internal/fileguard"
	"github.com/radmike78/scanner/pkg/feed"
	"github.com/radmike78/scanner/pkg/finding"
)

// State is feed.State, aliased so callers of this package do not need to import
// the feed package just to read what it reports about its own sources.
type State = feed.State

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
			in.Missing = append(in.Missing, "CISA KEV (source unavailable or invalid)")
		} else {
			in.Loaded = append(in.Loaded, fmt.Sprintf("CISA KEV (%d entries)", len(in.KEV)))
		}
	}
	if epssSrc != "" {
		if err := in.loadEPSS(ctx, epssSrc); err != nil {
			in.Missing = append(in.Missing, "EPSS (source unavailable or invalid)")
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
	limited := &io.LimitedReader{R: rc, N: 64<<20 + 1}
	dec := json.NewDecoder(limited)
	if err := dec.Decode(&doc); err != nil {
		return err
	}
	if dec.Decode(new(any)) != io.EOF || limited.N <= 0 || doc.Count != 0 && len(doc.Vulnerabilities) != doc.Count {
		return errors.New("incomplete or oversized KEV")
	}
	if len(doc.Vulnerabilities) == 0 {
		return fmt.Errorf("catalogue contained no entries")
	}
	entries := map[string]KEVEntry{}
	for _, v := range doc.Vulnerabilities {
		id := strings.ToUpper(v.CVE)
		if _, exists := entries[id]; exists || !strings.HasPrefix(id, "CVE-") {
			return errors.New("invalid KEV entry")
		}
		entries[id] = v
	}
	in.KEV = entries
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

	limited := &io.LimitedReader{R: r, N: 128<<20 + 1}
	scores := map[string]float64{}
	cr := csv.NewReader(limited)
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
		if len(rec) >= 2 && len(scores) == 0 && strings.EqualFold(rec[0], "cve") && strings.EqualFold(rec[1], "epss") {
			continue
		}
		if len(rec) < 2 || !strings.HasPrefix(strings.ToUpper(rec[0]), "CVE-") {
			return errors.New("invalid EPSS record")
		}
		id := strings.ToUpper(rec[0])
		score, err := strconv.ParseFloat(rec[1], 64)
		if _, exists := scores[id]; exists || err != nil || math.IsNaN(score) || score < 0 || score > 1 {
			return errors.New("invalid EPSS score")
		}
		scores[id] = score
	}
	if limited.N <= 0 || len(scores) == 0 {
		return errors.New("oversized or empty EPSS")
	}
	in.EPSS = scores
	return nil
}

// open reads a URL or a file, so the offline path is the same path.
func open(ctx context.Context, src string) (io.ReadCloser, error) {
	if !strings.HasPrefix(src, "http://") && !strings.HasPrefix(src, "https://") {
		return fileguard.Open(src, 128<<20, false)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, src, nil)
	if err != nil {
		return nil, err
	}
	if req.URL.Scheme != "https" || req.URL.User != nil {
		return nil, errors.New("expected HTTPS threat feed")
	}
	client := http.Client{Timeout: 2 * time.Minute, CheckRedirect: func(next *http.Request, via []*http.Request) error {
		if len(via) > 4 || next.URL.Scheme != "https" || next.URL.User != nil {
			return http.ErrUseLastResponse
		}
		return nil
	}}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, errors.Join(errors.New(resp.Status), resp.Body.Close())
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

// States describes the loaded exploitation data as feed state, so a change in
// it can be detected the same way a change in advisory data is.
//
// The snapshots are digests of the content that matters, which is not the same
// as a digest of the file. For KEV that is the set of catalogue entries: an
// addition is the event worth waking somebody for, and a reworded description
// is not. For EPSS it is the scores rounded to the step at which a move is
// worth reporting — the model rescores every CVE daily, and treating every
// third-decimal wobble as news is how a change feed becomes unreadable.
func (in *Intel) States(now time.Time) []State {
	var out []State

	if len(in.KEV) > 0 {
		cves := make([]string, 0, len(in.KEV))
		for cve := range in.KEV {
			cves = append(cves, cve)
		}
		sort.Strings(cves)
		h := sha256.New()
		for _, cve := range cves {
			fmt.Fprintf(h, "%s\n", cve)
		}
		out = append(out, State{
			SourceID: "cisa-kev", Snapshot: fmt.Sprintf("sha256:%x", h.Sum(nil)),
			LastSuccess: now, LastAttempt: now, Records: len(cves),
		})
	} else if in.wanted("CISA KEV") {
		out = append(out, State{SourceID: "cisa-kev", LastAttempt: now,
			ConsecutiveFailures: 1, LastError: strings.Join(in.Missing, "; ")})
	}

	if len(in.EPSS) > 0 {
		cves := make([]string, 0, len(in.EPSS))
		for cve := range in.EPSS {
			cves = append(cves, cve)
		}
		sort.Strings(cves)
		h := sha256.New()
		for _, cve := range cves {
			fmt.Fprintf(h, "%s=%.0f\n", cve, in.EPSS[cve]/EPSSStep)
		}
		out = append(out, State{
			SourceID: "epss", Snapshot: fmt.Sprintf("sha256:%x", h.Sum(nil)),
			LastSuccess: now, LastAttempt: now, Records: len(cves),
		})
	} else if in.wanted("EPSS") {
		out = append(out, State{SourceID: "epss", LastAttempt: now,
			ConsecutiveFailures: 1, LastError: strings.Join(in.Missing, "; ")})
	}
	return out
}

// EPSSStep is the granularity at which an EPSS change counts as a change.
const EPSSStep = 0.05

// wanted reports whether a source was asked for and failed, as opposed to
// simply not requested. A source nobody asked for is not a gap.
func (in *Intel) wanted(name string) bool {
	for _, m := range in.Missing {
		if strings.HasPrefix(m, name) {
			return true
		}
	}
	return false
}
