// Package cverecord enriches findings from the authoritative CVE record.
//
// Package advisories say which versions are affected. They mostly do not say
// what kind of flaw it is, what an attacker needs, or whether anyone is using
// it — and those are the questions a plan of attack is built from. The CVE
// record carries them: the CNA's CWE and CVSS vector, and, since 2024, CISA's
// own SSVC assessment (exploitation, automatable, technical impact) in its
// "vulnrichment" ADP container. That last one is the reason this package
// exists: it is a published, attributable answer to three of the four SSVC
// questions, from the agency whose decision model government buyers use.
//
// Records are fetched once and cached on disk, so a scan in an air-gapped
// network can carry the cache in the same way it carries the OSV archives.
// A CVE whose record could not be read is a gap, reported as one; it is never
// treated as a CVE nobody has assessed.
package cverecord

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/radmike78/scanner/internal/fileguard"
	"github.com/radmike78/scanner/pkg/feed"
	"github.com/radmike78/scanner/pkg/finding"
	"github.com/radmike78/scanner/pkg/match"
)

// BaseURL is the CVE Services API. A var so tests can point it elsewhere.
var BaseURL = "https://cveawg.mitre.org/api/cve/"

// MaxFetch bounds how many records one run will download. An image with a
// few thousand historical CVEs should not turn a scan into a crawl; anything
// past the bound is reported as a gap, never silently dropped.
const MaxFetch = 3000

// Record is the part of a CVE record the plan uses.
type Record struct {
	// V is the cache format. A cached record older than recordVersion lacks
	// fields this version reads, so it is fetched again when the network is
	// available and used as it is when it is not.
	V       int    `json:"v,omitempty"`
	CISAOrg string `json:"cisa_org,omitempty"`
	ID      string `json:"id"`
	// Title and Description are the CNA's own words about the flaw, in
	// English, bounded in length. They are untrusted published text.
	Title       string                  `json:"title,omitempty"`
	Description string                  `json:"description,omitempty"`
	Published   time.Time               `json:"published,omitempty"`
	CWEs        []string                `json:"cwes,omitempty"`
	CVSS31      string                  `json:"cvss31,omitempty"`
	CVSS40      string                  `json:"cvss40,omitempty"`
	CISA        *finding.SSVCAssessment `json:"cisa,omitempty"`
	ExploitRefs []string                `json:"exploit_refs,omitempty"`
	Fetched     time.Time               `json:"fetched"`
}

// Result is the outcome of one enrichment pass.
type Result struct {
	Records map[string]Record
	// Gaps are CVEs whose record could not be read, with the reason.
	Gaps []string
	// State is the feed state to record in the bundle.
	State feed.State
}

// recordVersion is bumped when Record gains a field worth re-reading for.
const recordVersion = 2

// maxDescription bounds the text kept from a record. Descriptions are a
// paragraph; anything far longer is not one.
const maxDescription = 2000

var cveID = regexp.MustCompile(`^CVE-\d{4}-\d{4,}$`)

// Options configure Enrich.
type Options struct {
	CacheDir string
	// MaxAge is how old a cached record may be before it is fetched again.
	// Exploitation status changes; CWE and vectors rarely do.
	MaxAge  time.Duration
	Offline bool
	Client  *http.Client
	Now     time.Time
}

// Enrich loads the CVE records for every CVE in findings and returns them.
func Enrich(ctx context.Context, findings []finding.Finding, opt Options) Result {
	if opt.Now.IsZero() {
		opt.Now = time.Now().UTC()
	}
	if opt.Client == nil {
		opt.Client = &http.Client{Timeout: 20 * time.Second}
	}
	if opt.MaxAge == 0 {
		opt.MaxAge = 7 * 24 * time.Hour
	}
	dir := filepath.Join(opt.CacheDir, "cve")
	res := Result{Records: map[string]Record{}, State: feed.State{SourceID: "cve-records", Scope: "cveawg"}}
	res.State.LastAttempt = opt.Now

	var ids []string
	seen := map[string]bool{}
	for _, f := range findings {
		if cveID.MatchString(f.RuleID) && !seen[f.RuleID] {
			seen[f.RuleID] = true
			ids = append(ids, f.RuleID)
		}
	}
	sort.Strings(ids)
	if len(ids) == 0 {
		res.State.LastSuccess = opt.Now
		return res
	}
	if !opt.Offline {
		if err := os.MkdirAll(dir, 0o750); err != nil {
			res.Gaps = append(res.Gaps, "CVE record cache: "+err.Error())
			return res
		}
	}

	var (
		mu      sync.Mutex
		wg      sync.WaitGroup
		fetched int
		failed  int
		lastErr string
	)
	work := make(chan string)
	for w := 0; w < 8; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for id := range work {
				rec, fromNet, err := load(ctx, dir, id, opt)
				mu.Lock()
				if err != nil {
					failed++
					lastErr = err.Error()
					res.Gaps = append(res.Gaps, fmt.Sprintf("%s: %v", id, err))
				} else {
					res.Records[id] = rec
					if fromNet {
						fetched++
					}
				}
				mu.Unlock()
			}
		}()
	}
	for i, id := range ids {
		if i >= MaxFetch {
			mu.Lock()
			res.Gaps = append(res.Gaps, fmt.Sprintf("%d further CVE records were not read (limit %d per run)", len(ids)-MaxFetch, MaxFetch))
			mu.Unlock()
			break
		}
		work <- id
	}
	close(work)
	wg.Wait()
	sort.Strings(res.Gaps)

	// The state is honest about partial success: some records read is a
	// success with gaps; none read when some were needed is a failure.
	if len(res.Records) > 0 {
		res.State.LastSuccess = opt.Now
		res.State.LastChange = opt.Now
		res.State.Snapshot = fmt.Sprintf("%d records, %d fetched now", len(res.Records), fetched)
	}
	if failed > 0 && len(res.Records) == 0 {
		res.State.ConsecutiveFailures = 1
		res.State.LastError = lastErr
	}
	return res
}

// load returns the record from the cache when it is fresh enough, and from
// the network otherwise. In offline mode a stale cached record is still used:
// old exploitation status is better than none, and the record carries its
// fetch time so the report can say how old it is.
func load(ctx context.Context, dir, id string, opt Options) (Record, bool, error) {
	path := filepath.Join(dir, id+".json")
	cached, cacheErr := readCache(path)
	if cacheErr == nil && (cached.ID != id || cached.Fetched.IsZero() || cached.Fetched.After(opt.Now)) {
		cacheErr = errors.New("invalid cached record identity or time")
	}
	if cacheErr == nil && (opt.Offline || (cached.V >= recordVersion && opt.Now.Sub(cached.Fetched) < opt.MaxAge)) {
		return cached, false, nil
	}
	if opt.Offline {
		return Record{}, false, errors.New("not in the offline cache")
	}
	rec, err := fetch(ctx, opt.Client, id, opt.Now)
	if err != nil {
		if cacheErr == nil {
			return cached, false, nil // keep the older copy rather than lose it
		}
		return Record{}, false, err
	}
	raw, err := json.Marshal(rec)
	if err != nil || fileguard.Store(path, raw) != nil {
		return Record{}, false, errors.New("could not persist CVE record")
	}
	return rec, true, nil
}

func readCache(path string) (Record, error) {
	raw, err := fileguard.Read(path, 8<<20, false)
	if err != nil {
		return Record{}, err
	}
	var r Record
	if err := json.Unmarshal(raw, &r); err != nil {
		return Record{}, err
	}
	return r, nil
}

func fetch(ctx context.Context, c *http.Client, id string, now time.Time) (Record, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, BaseURL+id, nil)
	if err != nil {
		return Record{}, err
	}
	req.Header.Set("Accept", "application/json")
	resp, err := c.Do(req)
	if err != nil {
		return Record{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return Record{}, errors.New("no CVE record published")
	}
	if resp.StatusCode != http.StatusOK {
		return Record{}, fmt.Errorf("CVE service answered %s", resp.Status)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20+1))
	if err != nil {
		return Record{}, err
	}
	if len(body) > 8<<20 {
		return Record{}, errors.New("oversized CVE record")
	}
	rec, err := Parse(body)
	if err != nil {
		return Record{}, err
	}
	if rec.ID != id {
		return Record{}, errors.New("CVE identity mismatch")
	}
	rec.Fetched = now
	return rec, nil
}

// container is the shape shared by the CNA and ADP parts of a CVE record.
type container struct {
	Title        string `json:"title"`
	Descriptions []struct {
		Lang  string `json:"lang"`
		Value string `json:"value"`
	} `json:"descriptions"`
	ProviderMetadata struct {
		ShortName string `json:"shortName"`
		OrgID     string `json:"orgId"`
	} `json:"providerMetadata"`
	ProblemTypes []struct {
		Descriptions []struct {
			CWEID string `json:"cweId"`
		} `json:"descriptions"`
	} `json:"problemTypes"`
	Metrics []struct {
		CVSSV31 *struct {
			VectorString string `json:"vectorString"`
		} `json:"cvssV3_1"`
		CVSSV40 *struct {
			VectorString string `json:"vectorString"`
		} `json:"cvssV4_0"`
		Other *struct {
			Type    string `json:"type"`
			Content struct {
				Timestamp time.Time           `json:"timestamp"`
				Role      string              `json:"role"`
				Options   []map[string]string `json:"options"`
			} `json:"content"`
		} `json:"other"`
	} `json:"metrics"`
	References []struct {
		URL  string   `json:"url"`
		Tags []string `json:"tags"`
	} `json:"references"`
}

// Parse reads a CVE JSON 5 record. The CNA's own data is preferred for CWE
// and CVSS; CISA's ADP container fills what the CNA left out, and is the only
// source of the SSVC assessment.
func Parse(raw []byte) (Record, error) {
	var doc struct {
		CVEMetadata struct {
			CVEID         string  `json:"cveId"`
			State         string  `json:"state"`
			DatePublished cveTime `json:"datePublished"`
		} `json:"cveMetadata"`
		Containers struct {
			CNA container   `json:"cna"`
			ADP []container `json:"adp"`
		} `json:"containers"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return Record{}, fmt.Errorf("decode CVE record: %w", err)
	}
	r := Record{V: recordVersion, ID: doc.CVEMetadata.CVEID, Published: doc.CVEMetadata.DatePublished.Time}
	r.Title = clean(doc.Containers.CNA.Title, 200)
	for _, d := range doc.Containers.CNA.Descriptions {
		if l := strings.ToLower(d.Lang); l == "en" || strings.HasPrefix(l, "en-") || strings.HasPrefix(l, "en_") {
			r.Description = clean(d.Value, maxDescription)
			break
		}
	}
	all := append([]container{doc.Containers.CNA}, doc.Containers.ADP...)
	for i, c := range all {
		for _, pt := range c.ProblemTypes {
			for _, d := range pt.Descriptions {
				if id := strings.ToUpper(strings.TrimSpace(d.CWEID)); strings.HasPrefix(id, "CWE-") {
					r.CWEs = appendUnique(r.CWEs, id)
				}
			}
		}
		for _, m := range c.Metrics {
			if m.CVSSV31 != nil && r.CVSS31 == "" {
				r.CVSS31 = m.CVSSV31.VectorString
			}
			if m.CVSSV40 != nil && r.CVSS40 == "" {
				r.CVSS40 = m.CVSSV40.VectorString
			}
			if i > 0 && c.ProviderMetadata.ShortName == "CISA-ADP" && m.Other != nil && strings.EqualFold(m.Other.Type, "ssvc") && r.CISA == nil {
				r.CISAOrg = c.ProviderMetadata.OrgID
				a := &finding.SSVCAssessment{
					Assessor:   orDefault(c.ProviderMetadata.ShortName, "unknown"),
					AssessedAt: m.Other.Content.Timestamp,
				}
				for _, opt := range m.Other.Content.Options {
					for k, v := range opt {
						switch strings.ToLower(k) {
						case "exploitation":
							a.Exploitation = normalizeExploitation(v)
						case "automatable":
							a.Automatable = strings.ToLower(v)
						case "technical impact":
							a.TechnicalImpact = strings.ToLower(v)
						}
					}
				}
				r.CISA = a
			}
		}
		for _, ref := range c.References {
			for _, t := range ref.Tags {
				if strings.EqualFold(t, "exploit") {
					r.ExploitRefs = appendUnique(r.ExploitRefs, ref.URL)
				}
			}
			if match.IsExploitHost(ref.URL) {
				r.ExploitRefs = appendUnique(r.ExploitRefs, ref.URL)
			}
		}
	}
	return r, nil
}

// cveTime reads the timestamps CVE records carry, which come with and
// without a zone. A date that cannot be read is left zero, not an error: the
// publication date is context, and a record is still worth having without it.
type cveTime struct{ time.Time }

func (t *cveTime) UnmarshalJSON(b []byte) error {
	s := strings.Trim(string(b), `"`)
	for _, layout := range []string{time.RFC3339Nano, "2006-01-02T15:04:05.999999999", "2006-01-02T15:04:05", "2006-01-02"} {
		if v, err := time.Parse(layout, s); err == nil {
			t.Time = v.UTC()
			return nil
		}
	}
	return nil
}

// clean makes published text safe to carry: one line of printable
// characters, bounded. It does not make the text trustworthy.
func clean(s string, max int) string {
	s = strings.Join(strings.Fields(strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f || (r >= 0x80 && r < 0xa0) || r == 0x2028 || r == 0x2029 || (r >= 0x202a && r <= 0x202e) || (r >= 0x2066 && r <= 0x2069) {
			return ' '
		}
		return r
	}, s)), " ")
	if r := []rune(s); len(r) > max {
		s = strings.TrimSpace(string(r[:max])) + "…"
	}
	return s
}

// normalizeExploitation maps SSVC's spellings ("public poc", "PoC") onto the
// three values the rest of Krino uses.
func normalizeExploitation(v string) string {
	v = strings.ToLower(strings.TrimSpace(v))
	switch {
	case v == "active":
		return "active"
	case strings.Contains(v, "poc"):
		return "poc"
	case v == "none":
		return "none"
	}
	return v
}

// Apply copies what the records say into the findings: CWE where the
// advisory had none, vectors where it had none, exploit references and
// CISA's assessment always. Advisory data is never overwritten, because the
// distro's view of its own package is closer to the truth than the CNA's
// view of the upstream project.
func Apply(findings []finding.Finding, recs map[string]Record) []finding.Finding {
	out := make([]finding.Finding, len(findings))
	for i, f := range findings {
		r, ok := recs[f.RuleID]
		if !ok {
			out[i] = f
			continue
		}
		for _, c := range r.CWEs {
			f.Weaknesses = appendUnique(f.Weaknesses, c)
		}
		if f.Threat.CVSSVector == "" && r.CVSS31 != "" {
			if score, ok := match.CVSS31BaseScore(r.CVSS31); ok {
				f.Threat.CVSSVector = r.CVSS31
				f.Threat.CVSSBase = score
				if f.Severity == finding.SeverityUnknown || f.Severity == "" {
					f.Severity = severityFor(score)
				}
			}
		}
		if f.Threat.CVSSv4Vector == "" {
			f.Threat.CVSSv4Vector = r.CVSS40
		}
		for _, u := range r.ExploitRefs {
			f.Threat.ExploitRefs = appendUnique(f.Threat.ExploitRefs, u)
		}
		if r.CISA != nil {
			a := *r.CISA
			f.Threat.CISA = &a
		}
		f.VulnTitle, f.VulnSummary, f.VulnPublished = r.Title, r.Description, r.Published
		out[i] = f
	}
	return out
}

func severityFor(score float64) finding.Severity {
	switch {
	case score >= 9.0:
		return finding.SeverityCritical
	case score >= 7.0:
		return finding.SeverityHigh
	case score >= 4.0:
		return finding.SeverityMedium
	case score > 0:
		return finding.SeverityLow
	}
	return finding.SeverityNone
}

func appendUnique(in []string, s string) []string {
	for _, x := range in {
		if x == s {
			return in
		}
	}
	return append(in, s)
}

func orDefault(v, d string) string {
	if v == "" {
		return d
	}
	return v
}
