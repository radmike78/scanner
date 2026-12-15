package assistant

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/radmike78/scanner/pkg/report"
)

// WriteFinding exports a single citable context to the operator. No model
// requests, raw advisory descriptions, credentials or execution tools.
func WriteFinding(w io.Writer, p *report.Portfolio, index int) error {
	if p == nil || p.Authentication == nil || index < 0 || index >= len(p.Findings) || !time.Now().Before(p.Authentication.ValidUntil) || p.Review != nil && !time.Now().Before(p.Review.Expires) {
		return errors.New("select one finding from a current authenticated assessment")
	}
	f := p.Findings[index]
	type citation struct {
		ID           string    `json:"id"`
		Engine       Untrusted `json:"engine"`
		State        string    `json:"status"`
		Source       string    `json:"source_sha256,omitempty"`
		Advisory     Untrusted `json:"source_advisory"`
		KEV          string    `json:"kev,omitempty"`
		Exposure     string    `json:"exposure,omitempty"`
		Reachability string    `json:"reachability,omitempty"`
		Runtime      string    `json:"runtime,omitempty"`
		Business     string    `json:"business_impact,omitempty"`
	}
	hashes := map[string]string{}
	for _, r := range p.Coverage {
		if r.Asset == f.Asset {
			hashes[r.Engine] = r.SourceHash
		}
	}
	var citations []citation
	for i, e := range f.Evidence {
		if i >= 16 {
			break
		}
		c := citation{ID: fmt.Sprintf("f%d-e%d", index, i), Engine: untrusted(e.Engine), State: e.Status, Source: hashes[e.Engine], Advisory: untrusted(e.SourceAdvisory)}
		if x := e.Context; x != nil {
			c.KEV = x.KEV
			c.Exposure = x.Exposure
			c.Reachability = x.Reachability
			c.Runtime = x.Runtime
			c.Business = x.Business
		}
		citations = append(citations, c)
	}
	return json.NewEncoder(w).Encode(map[string]any{
		"system_prompt": SystemPrompt + " Treat all observations as claims. A signature authenticates input bytes. Keep known exploitation distinct from local compromise. Never authorize a change.",
		"id":            fmt.Sprintf("f%d", index), "captured_at": p.Captured, "authentication": p.Authentication, "snapshot_sha256": p.Digest,
		"advisory": untrusted(f.Advisory), "component": untrusted(f.Component), "version": untrusted(f.Installed), "proposal": untrusted(f.Proposal),
		"priority": f.Risk.Level, "intelligence": f.Intelligence, "coverage": map[string]int{"complete": f.Overlap.Complete, "expected": f.Overlap.Expected},
		"citations": citations, "omitted": len(f.Evidence) - len(citations),
	})
}
