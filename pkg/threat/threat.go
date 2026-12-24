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
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/csv"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"regexp"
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
	// EU maps a CVE to its entry in the EU Vulnerability Database, for the
	// vulnerabilities that database marks as exploited.
	EU      map[string]EUEntry
	sources map[string]*sourceRead
}

// KEVEntry is one catalogue record.
type KEVEntry struct {
	CVE        string    `json:"cveID"`
	Vendor     string    `json:"vendorProject"`
	Product    string    `json:"product"`
	Name       string    `json:"vulnerabilityName"`
	DueDate    string    `json:"dueDate"`
	Ransomware string    `json:"knownRansomwareCampaignUse"`
	DateAdded  string    `json:"dateAdded"`
	Added      time.Time `json:"-"`
}

// Load fetches both sources. Either may be a URL or a local path; an empty
// string means skip that source. Failure to load one is recorded and the other
// still applies, because ranking with EPSS alone beats ranking with neither.
func Load(ctx context.Context, kevSrc, epssSrc string) *Intel {
	return LoadPinned(ctx, kevSrc, epssSrc, "", "", false)
}

// sourceRead tracks the original download separately from the semantic
// ranking snapshot, which deliberately ignores small score changes.
type sourceRead struct {
	expired           bool
	issued, attempted time.Time
	digest, method    string
	// keep, when set, receives the bytes as they are read, so that a copy
	// that passed every check can be saved for a scan with no connection.
	keep *bytes.Buffer
	// saved is set when what was read is such a copy.
	saved bool
}

// staleBudget is how old a source's own publication date may be.
//
// CISA stamps the catalogue when it last changed, not when it was last
// served, and it changes on working days. A copy fetched live on a Monday is
// routinely three days "old" and complete. Judging a live fetch by the
// two-day sync budget threw the whole list away every weekend and holiday,
// and a scan without it cannot tell which flaws are under attack. A live
// fetch is therefore held to how long the publisher may plausibly stay
// quiet. A local copy keeps the short budget, because for a file its date is
// the only evidence of how old the copy is.
func staleBudget(id, method string) time.Duration {
	if strings.HasPrefix(method, savedCopy) {
		return savedMax
	}
	budget := feed.SourceByID(feed.DefaultSources())[id].MaxStaleness
	if id == "cisa-kev" && strings.HasPrefix(method, "HTTPS") && budget < kevQuiet {
		budget = kevQuiet
	}
	return budget
}

// kevQuiet is how long CISA's catalogue may go without a new entry before a
// live copy is treated as a broken feed rather than a quiet period.
const kevQuiet = 21 * 24 * time.Hour

var (
	cveID    = regexp.MustCompile(`^CVE-[0-9]{4}-[0-9]{4,19}$`)
	rawPin   = regexp.MustCompile(`^[a-f0-9]{64}$`)
	stale    = errors.New("publisher timestamp stale")
	undated  = errors.New("publication time unknown")
	future   = errors.New("publisher timestamp in future")
	mismatch = errors.New("SHA-256 mismatch")
)

// LoadPinned checks optional operator-provided SHA-256 pins over source
// bytes (including gzip framing) before publishing either set of scores.
func LoadPinned(ctx context.Context, kevSrc, epssSrc, kevPin, epssPin string, offline bool) *Intel {
	return LoadWith(ctx, Options{KEV: kevSrc, EPSS: epssSrc, KEVPin: kevPin, EPSSPin: epssPin, Offline: offline})
}

// SourceSummary never echoes URLs, paths, query parameters or parser errors.
func (in *Intel) SourceSummary(id string) string {
	m := in.sources[id]
	if m == nil {
		return ""
	}
	issued := "unknown"
	if !m.issued.IsZero() {
		issued = m.issued.UTC().Format(time.RFC3339Nano)
	}
	hash := m.digest
	if hash == "" {
		hash = "unavailable"
	}
	return fmt.Sprintf("%s · published %s · SHA-256 %s", m.method, issued, hash)
}

func (in *Intel) read(ctx context.Context, id, src, pin string, m *sourceRead) error {
	if src == "" || (pin != "" && !rawPin.MatchString(pin)) {
		return mismatch
	}
	rc, err := open(ctx, src)
	if err != nil {
		return err
	}
	defer rc.Close()
	var body io.Reader = rc
	if m.keep != nil {
		body = io.TeeReader(rc, m.keep)
	}
	raw := &io.LimitedReader{R: body, N: 128<<20 + 1}
	h := sha256.New()
	input := bufio.NewReaderSize(io.TeeReader(raw, h), 4096)
	var tmp Intel
	if id == "cisa-kev" {
		err = tmp.loadKEV(input, m)
	} else {
		err = tmp.loadEPSS(input, m)
	}
	if err != nil {
		return err
	}
	if _, err = input.Peek(1); err != io.EOF || raw.N <= 0 || ctx.Err() != nil {
		return errors.New("incomplete feed")
	}
	m.digest = fmt.Sprintf("%x", h.Sum(nil))
	if pin != "" {
		if pin != m.digest {
			return mismatch
		}
		m.method += " + matching pin"
	}
	now := time.Now().UTC()
	budget := staleBudget(id, m.method)
	switch {
	case m.issued.IsZero():
		// Retain legacy offline imports for review. They cannot pass
		// freshness checks. Remote sources must always be dated.
		if strings.HasPrefix(src, "https://") || pin != "" {
			return undated
		}
	case m.issued.After(now):
		return future
	case now.Sub(m.issued) > budget:
		return stale
	}
	if id == "cisa-kev" {
		in.KEV = tmp.KEV
	} else {
		in.EPSS = tmp.EPSS
	}
	return nil
}

func (in *Intel) loadKEV(rc io.Reader, m *sourceRead) error {
	var doc struct {
		Count           *int           `json:"count"`
		Released        jsontext.Value `json:"dateReleased"`
		Vulnerabilities []KEVEntry     `json:"vulnerabilities"`
	}
	limited := &io.LimitedReader{R: rc, N: 64<<20 + 1}
	if err := json.UnmarshalRead(limited, &doc); err != nil {
		return err
	}
	if limited.N <= 0 || doc.Count != nil && len(doc.Vulnerabilities) != *doc.Count {
		return errors.New("incomplete or oversized KEV")
	}
	if len(doc.Released) > 0 {
		if doc.Count == nil || json.Unmarshal(doc.Released, &m.issued) != nil || m.issued.IsZero() {
			return errors.New("invalid KEV metadata")
		}
	}
	if len(doc.Vulnerabilities) == 0 {
		return fmt.Errorf("catalogue contained no entries")
	}
	entries := map[string]KEVEntry{}
	for _, v := range doc.Vulnerabilities {
		id := strings.ToUpper(v.CVE)
		if _, exists := entries[id]; exists || !cveID.MatchString(id) {
			return errors.New("invalid KEV entry")
		}
		entries[id] = v
	}
	in.KEV = entries
	return nil
}

func (in *Intel) loadEPSS(rc *bufio.Reader, m *sourceRead) error {
	var r io.Reader = rc
	if magic, _ := rc.Peek(2); string(magic) == "\x1f\x8b" {
		zr, err := gzip.NewReader(rc)
		if err != nil {
			return err
		}
		defer zr.Close()
		r = zr
	}

	limited := &io.LimitedReader{R: r, N: 128<<20 + 1}
	scores := map[string]float64{}
	reader := bufio.NewReader(limited)
	// FIRST publishes score_date in the initial comment. Do not let
	// csv.Comment silently discard a second or malformed declaration.
	if ch, _ := reader.Peek(1); string(ch) == "#" {
		line, err := reader.ReadSlice('\n')
		if err != nil {
			return err
		}
		for _, v := range strings.Split(strings.TrimSpace(string(line[1:])), ",") {
			k, value, ok := strings.Cut(strings.TrimSpace(v), ":")
			if k == "model_version" && ok && value != "" && !strings.Contains(value, ":") {
				continue
			}
			if k != "score_date" || !ok || !m.issued.IsZero() {
				return errors.New("invalid EPSS metadata")
			}
			m.issued, err = time.Parse(time.RFC3339, value)
			if err != nil || m.issued.IsZero() {
				return errors.New("invalid EPSS timestamp")
			}
		}
	}
	cr := csv.NewReader(reader)
	cr.ReuseRecord = true
	header := false
	for {
		rec, err := cr.Read()
		if err == io.EOF {
			break
		}
		if err != nil {
			return err
		}
		if !header && (len(rec) == 2 || len(rec) == 3 && strings.EqualFold(rec[2], "percentile")) && len(scores) == 0 && strings.EqualFold(rec[0], "cve") && strings.EqualFold(rec[1], "epss") {
			header = true
			continue
		}
		// The file has some four hundred thousand rows, so the number is
		// checked by hand: the pattern said the same and took longer.
		id := strings.ToUpper(rec[0])
		if len(rec) < 2 || len(rec) > 3 || len(scores) >= 2000000 || !isCVE(id) || (!m.issued.IsZero() && !header) {
			return errors.New("invalid EPSS record")
		}
		score, err := strconv.ParseFloat(rec[1], 64)
		if _, exists := scores[id]; exists || err != nil || math.IsNaN(score) || score < 0 || score > 1 {
			return errors.New("invalid EPSS score")
		}
		if len(rec) == 3 {
			percentile, err := strconv.ParseFloat(rec[2], 64)
			if err != nil || math.IsNaN(percentile) || percentile < 0 || percentile > 1 {
				return errors.New("invalid EPSS percentile")
			}
		}
		scores[id] = score
	}
	if limited.N <= 0 || len(scores) == 0 {
		return errors.New("oversized or empty EPSS")
	}
	in.EPSS = scores
	return nil
}

// transport is nil outside tests, which gives the usual one.
var transport http.RoundTripper

// Never print an untrusted status phrase, private URL or caller path.
type httpFailure int

func (s httpFailure) Error() string { return fmt.Sprintf("HTTP %d", int(s)) }

// open reads a URL or a file, so the offline path is the same path.
func open(ctx context.Context, src string) (io.ReadCloser, error) {
	if !strings.HasPrefix(src, "http://") && !strings.HasPrefix(src, "https://") {
		return fileguard.Open(src, 128<<20, false)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, src, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept-Encoding", "identity")
	if req.URL.Scheme != "https" || req.URL.User != nil {
		return nil, errors.New("expected HTTPS threat feed")
	}
	client := http.Client{Timeout: 2 * time.Minute, Transport: transport, CheckRedirect: func(next *http.Request, via []*http.Request) error {
		if len(via) > 4 || next.URL.Scheme != "https" || next.URL.User != nil || !strings.EqualFold(next.URL.Host, req.URL.Host) {
			return http.ErrUseLastResponse
		}
		return nil
	}}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, errors.Join(httpFailure(resp.StatusCode), resp.Body.Close())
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
			if added, err := time.Parse("2006-01-02", entry.DateAdded); err == nil {
				out[i].Threat.KEVAddedAt = added
			}
			out[i].Threat.KEVRansomware = strings.EqualFold(entry.Ransomware, "Known")
			if out[i].Title == "" {
				out[i].Title = entry.Name
			}
		}
		if score, ok := in.EPSS[cve]; ok {
			out[i].Threat.EPSS = score
		}
		if e, ok := in.EU[cve]; ok {
			out[i].Threat.EUExploited, out[i].Threat.EUVDID, out[i].Threat.EUExploitedAt = true, e.ID, e.Since
		}
	}
	return out
}

// Summary is a line for the top of a report, including what is missing.
func (in *Intel) Summary() string {
	if len(in.Loaded) == 0 {
		if len(in.Missing) > 0 {
			return "no exploitation data loaded · " + strings.Join(in.Missing, ", ")
		}
		return "no exploitation data loaded"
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
		// Written by hand, a line at a time through a buffer. It is the
		// same text as "%s=%.0f\n" gives, for every one of the scores.
		w := bufio.NewWriterSize(h, 64<<10)
		var line []byte
		for _, cve := range cves {
			line = append(line[:0], cve...)
			line = append(line, '=')
			line = strconv.AppendFloat(line, in.EPSS[cve]/EPSSStep, 'f', 0, 64)
			line = append(line, '\n')
			_, _ = w.Write(line)
		}
		_ = w.Flush()
		out = append(out, State{
			SourceID: "epss", Snapshot: fmt.Sprintf("sha256:%x", h.Sum(nil)),
			LastSuccess: now, LastAttempt: now, Records: len(cves),
		})
	} else if in.wanted("EPSS") {
		out = append(out, State{SourceID: "epss", LastAttempt: now,
			ConsecutiveFailures: 1, LastError: strings.Join(in.Missing, "; ")})
	}
	if len(in.EU) > 0 {
		cves := make([]string, 0, len(in.EU))
		for cve := range in.EU {
			cves = append(cves, cve)
		}
		sort.Strings(cves)
		h := sha256.New()
		for _, cve := range cves {
			fmt.Fprintf(h, "%s\n", cve)
		}
		out = append(out, State{
			SourceID: "euvd", Snapshot: fmt.Sprintf("sha256:%x", h.Sum(nil)),
			LastSuccess: now, LastAttempt: now, Records: len(cves),
		})
	} else if in.wanted(euName) {
		out = append(out, State{SourceID: "euvd", LastAttempt: now,
			ConsecutiveFailures: 1, LastError: strings.Join(in.Missing, "; ")})
	}
	for i := range out {
		st := &out[i]
		if m := in.sources[st.SourceID]; m != nil {
			st.LastAttempt = m.attempted
			st.Saved = m.saved
			// A dated source which passed decoding and pin checks but
			// exceeded its age limit stays stale, with no usable snapshot.
			if st.Records > 0 || m.expired {
				st.LastSuccess = m.issued.UTC()
				st.LastChange = st.LastSuccess
				if m.issued.IsZero() {
					st.LastError = undated.Error()
				}
			}
		}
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

// PinnedSource returns publication identity only for successful, dated,
// integrity-checked imports. Consumers must recheck expiry at use time.
func (in *Intel) PinnedSource(id string) (string, time.Time) {
	m := in.sources[id]
	if m == nil || m.expired || !strings.HasSuffix(m.method, " + matching pin") || id == "cisa-kev" && len(in.KEV) == 0 || id == "epss" && len(in.EPSS) == 0 {
		return "", time.Time{}
	}
	return m.digest, m.issued
}

// isCVE reports whether s is a CVE number written in capitals: CVE, a
// four-digit year, and four to nineteen more digits.
func isCVE(s string) bool {
	if len(s) < 13 || len(s) > 28 || s[:4] != "CVE-" || s[8] != '-' {
		return false
	}
	for i := 4; i < len(s); i++ {
		if i == 8 {
			continue
		}
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}
