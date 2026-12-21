package report

import (
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"io"
	"regexp"
	"slices"
	"time"

	"github.com/radmike78/scanner/pkg/cverecord"
	"github.com/radmike78/scanner/pkg/match"
)

// Public research never contains a workload, an inferred disposition or
// executable recommendations. The signed originals stay in the peer store.
type researchFile struct {
	KEV       *SignalRevision `json:"kev,omitempty"`
	EPSS      *SignalRevision `json:"epss,omitempty"`
	Schema    string          `json:"schema"`
	Retrieved time.Time       `json:"retrieved"`
	Expires   time.Time       `json:"expires"`
	Entries   []struct {
		Ubuntu []byte   `json:"ubuntu_osv,omitempty"`
		Debian []byte   `json:"debian_osv,omitempty"`
		GitHub []byte   `json:"github,omitempty"`
		OSV    [][]byte `json:"github_osv,omitempty"`
		Listed bool     `json:"kev_listed,omitempty"`
		Score  *float64 `json:"epss,omitempty"`
		Source string   `json:"source"`
		Record []byte   `json:"record"`
		NVD    []byte   `json:"nvd,omitempty"`
	} `json:"entries"`
}

type Research struct {
	limits       map[coordinate][]repairInterval
	replacements map[coordinate][]string
	packages     map[string][]advisoryHit
	count        int
	KEV          *SignalRevision   `json:"kev,omitempty"`
	EPSS         *SignalRevision   `json:"epss,omitempty"`
	Digest       string            `json:"sha256"`
	Signer       string            `json:"signer_sha256"`
	Retrieved    time.Time         `json:"retrieved"`
	Expires      time.Time         `json:"expires"`
	Records      map[string]Record `json:"records"`
}
type Record struct {
	limits      []repairInterval
	CVERevision string           `json:"-"`
	NVDRevision string           `json:"-"`
	Sources     []AdvisorySource `json:"sources,omitempty"`
	vendor      *vendorIndex
	Listed      bool      `json:"kev_listed,omitempty"`
	Score       *float64  `json:"epss,omitempty"`
	Source      string    `json:"source"`
	Revision    string    `json:"sha256"`
	Published   time.Time `json:"published"`
	Updated     time.Time `json:"updated"`
	NVD         string    `json:"nvd_sha256,omitempty"`
	Modified    time.Time `json:"nvd_modified,omitzero"`
	CWEs        []string  `json:"weaknesses,omitempty"`
	Vectors     []string  `json:"vectors,omitempty"`
	Active      time.Time `json:"cisa_active,omitzero"`
}

var researchID = regexp.MustCompile(`^CVE-[0-9]{4}-[0-9]{4,12}$`)
var errResearch = errors.New("invalid or outdated public research")

// VerifyResearch validates the entire pinned revision before indexing any
// record. Only controlled fields are projected, never titles, links or prose.
func VerifyResearch(doc, sig, key io.Reader, pin string, now time.Time) (*Research, error) {
	raw, signer, err := authenticate(doc, sig, key, 16<<20)
	if err != nil {
		return nil, errResearch
	}
	return parseResearch(raw, signer, pin, now)
}

// Only authenticated bytes may enter the parser. Historical comparison
// never returns an expired index to a consumer.
func parseResearch(raw []byte, signer, pin string, now time.Time) (*Research, error) {
	var d researchFile
	if contextHash(raw) != pin || json.Unmarshal(raw, &d, json.RejectUnknownMembers(true)) != nil || d.Schema != "krino.research/v1" || d.Retrieved.IsZero() || d.Retrieved.After(now) || !d.Expires.After(now) || d.Expires.After(d.Retrieved.Add(24*time.Hour)) || len(d.Entries) == 0 || len(d.Entries) > 256 {
		return nil, errResearch
	}
	if !d.KEV.valid("cisa-kev", d) || !d.EPSS.valid("epss", d) {
		return nil, errResearch
	}
	index := &Research{Digest: pin, Signer: signer, Retrieved: d.Retrieved, Expires: d.Expires, Records: map[string]Record{}, KEV: d.KEV, EPSS: d.EPSS}
	for _, entry := range d.Entries {
		var doc struct {
			Meta struct {
				ID        string    `json:"cveId"`
				State     string    `json:"state"`
				Published time.Time `json:"datePublished"`
				Updated   time.Time `json:"dateUpdated"`
			} `json:"cveMetadata"`
		}
		if len(entry.Record) > 1<<20 || len(entry.NVD) > 1<<20 || !slices.Contains([]string{"cveawg.mitre.org", "raw.githubusercontent.com"}, entry.Source) || json.Unmarshal(entry.Record, &doc) != nil {
			return nil, errResearch
		}
		m := doc.Meta
		parsed, err := cverecord.Parse(entry.Record)
		if err != nil || parsed.ID != m.ID || m.State != "PUBLISHED" || !researchID.MatchString(m.ID) || index.Records[m.ID].Revision != "" || m.Published.IsZero() || m.Updated.Before(m.Published) || m.Updated.After(d.Retrieved) {
			return nil, errResearch
		}
		if entry.Listed && d.KEV == nil || entry.Score != nil && (d.EPSS == nil || *entry.Score < 0 || *entry.Score > 1) {
			return nil, errResearch
		}
		r := Record{CVERevision: publisherRevision(entry.Record), Score: entry.Score, Listed: entry.Listed, Source: entry.Source, Revision: contextHash(entry.Record), Published: m.Published, Updated: m.Updated}
		if r.CVERevision == "" {
			return nil, errResearch
		}
		for _, c := range parsed.CWEs {
			r.add(c, "")
		}
		r.add("", parsed.CVSS31)
		r.add("", parsed.CVSS40)
		if a := parsed.CISA; a != nil && parsed.CISAOrg == "134c704f-9b21-4f2e-91b3-4a467353bcc0" && a.Assessor == "CISA-ADP" && a.Exploitation == "active" && !a.AssessedAt.IsZero() && !a.AssessedAt.After(d.Retrieved) {
			r.Active = a.AssessedAt
		}
		if entry.NVD != nil && !r.addNVD(entry.NVD, m.ID, d.Retrieved) {
			return nil, errResearch
		}
		if !r.addPackages(m.ID, entry.Debian, entry.GitHub, entry.OSV, d.Retrieved) ||
			(entry.Ubuntu != nil && !r.addOSV(entry.Ubuntu, m.ID, nil, d.Retrieved, true)) {
			return nil, errResearch
		}
		if !index.indexPackages(m.ID, r) {
			return nil, errResearch
		}
		index.Records[m.ID] = r
	}
	return index, nil
}

// Normalize only serialization differences in the publisher floor. The
// signed bytes and displayed SHA-256 are always exact. Keep number tokens
// and array order so distinct high precision claims cannot compare equal.
func publisherRevision(raw []byte) string {
	data := jsontext.Value(slices.Clone(raw))
	if data.Format(jsontext.ReorderRawObjects(true)) != nil {
		return ""
	}
	return contextHash(data)
}

func (r *Record) add(c, v string) {
	if cwePattern.MatchString(c) && !slices.Contains(r.CWEs, c) && len(r.CWEs) < 16 {
		r.CWEs = append(r.CWEs, c)
	}
	if baseVector.MatchString(v) && !slices.Contains(r.Vectors, v) && len(r.Vectors) < 8 {
		r.Vectors = append(r.Vectors, v)
	}
}

func (r *Record) addNVD(raw []byte, id string, at time.Time) bool {
	type metric struct {
		Data struct {
			Vector string `json:"vectorString"`
		} `json:"cvssData"`
	}
	var n struct {
		Items []struct {
			CVE struct {
				ID         string `json:"id"`
				Status     string `json:"vulnStatus"`
				Updated    string `json:"lastModified"`
				Weaknesses []struct {
					Description []struct {
						Value string `json:"value"`
					} `json:"description"`
				} `json:"weaknesses"`
				Metrics struct {
					V31 []metric `json:"cvssMetricV31"`
					V40 []metric `json:"cvssMetricV40"`
				} `json:"metrics"`
			} `json:"cve"`
		} `json:"vulnerabilities"`
	}
	if json.Unmarshal(raw, &n) != nil || len(n.Items) != 1 {
		return false
	}
	c := n.Items[0].CVE
	updated, err := time.Parse("2006-01-02T15:04:05", c.Updated)
	if err != nil || updated.After(at) || c.ID != id || c.Status == "" || c.Status == "Rejected" {
		return false
	}
	// The NVD wrapper has a request timestamp. Pin the whole response for
	// audit, but compare the actual CVE object at a given publisher date.
	var content struct {
		Items []struct {
			CVE jsontext.Value `json:"cve"`
		} `json:"vulnerabilities"`
	}
	if json.Unmarshal(raw, &content) != nil || len(content.Items) != 1 {
		return false
	}
	r.NVDRevision = publisherRevision(content.Items[0].CVE)
	if r.NVDRevision == "" {
		return false
	}
	r.NVD = contextHash(raw)
	r.Modified = updated
	for _, w := range c.Weaknesses {
		for _, d := range w.Description {
			r.add(d.Value, "")
		}
	}
	for _, v := range append(c.Metrics.V31, c.Metrics.V40...) {
		r.add("", v.Data.Vector)
	}
	return true
}

// AttachResearch copies only public facts needed by this authorized response.
// Recompute on replay. Never add a fictional scanner, vote or coverage claim.
func (p *Portfolio) AttachResearch(index *Research, now time.Time) {
	if index == nil || now.Before(index.Retrieved) || !now.Before(index.Expires) {
		return
	}
	subset := *index
	subset.packages = nil
	subset.Records = map[string]Record{}
	for i := range p.Findings {
		f := &p.Findings[i]
		if rec, ok := index.Records[f.Advisory]; ok {
			subset.Records[f.Advisory] = rec
		}
	}
	p.Research = &subset
}

func (p *Portfolio) researchFor(f *Instance, now time.Time) (Record, bool) {
	if p.Research == nil || now.Before(p.Research.Retrieved) || !now.Before(p.Research.Expires) {
		return Record{}, false
	}
	r, ok := p.Research.Records[f.Advisory]
	if !ok {
		return Record{}, false
	}
	// Escalate through Rank only. Keep the original evidence and severity.
	for _, v := range append(slices.Clone(r.Vectors), "") {
		c := &RiskContext{Advisory: &AdvisoryFacts{}}
		if r.Listed {
			c.KEV = "listed"
		}
		if !r.Active.IsZero() {
			c.Advisory.Maturity = "in_the_wild"
		}
		if score, valid := match.CVSS31BaseScore(v); valid {
			c.CVSS = &score
		}
		rank := Rank(Instance{Evidence: []Evidence{{Context: c, EPSS: r.Score}}})
		if (rank.Level == "Urgent" || rank.Level == "High") && campaignPriority(rank.Level) < campaignPriority(f.Risk.Level) {
			f.Risk.Level = rank.Level
			f.Risk.Reasons = append(f.Risk.Reasons, "Approved CVE research · "+rank.Reasons[len(rank.Reasons)-1])
		}
	}
	return r, true
}
