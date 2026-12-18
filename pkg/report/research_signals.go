package report

import (
	"context"
	"encoding/json/v2"
	"io"
	"time"

	"github.com/radmike78/scanner/pkg/cverecord"
	"github.com/radmike78/scanner/pkg/feed"
	"github.com/radmike78/scanner/pkg/threat"
)

type SignalRevision struct {
	Digest    string    `json:"sha256"`
	Published time.Time `json:"published"`
}

func (s *SignalRevision) valid(id string, d researchFile) bool {
	return s == nil || imageHash(s.Digest) && !s.Published.IsZero() && !s.Published.After(d.Retrieved) && !d.Expires.After(s.Published.Add(feed.SourceByID(feed.DefaultSources())[id].MaxStaleness))
}

// StageSignals is an offline, administrator-side reduction. Its output is
// unsigned. Review the originals and the reduction before signing together.
func StageSignals(ctx context.Context, input io.Reader, out io.Writer, kev, kPin, epss, ePin string) error {
	raw, err := boundedRead(input, 16<<20)
	var d researchFile
	if err != nil || json.Unmarshal(raw, &d, json.RejectUnknownMembers(true)) != nil || d.Schema != "krino.research/v1" || len(d.Entries) == 0 || len(d.Entries) > 256 || (kev == "") != (kPin == "") || (epss == "") != (ePin == "") || kev == "" && epss == "" {
		return errResearch
	}
	in := threat.LoadPinned(ctx, kev, epss, kPin, ePin, true)
	if len(in.Missing) > 0 {
		return errResearch
	}
	revision := func(id string) *SignalRevision {
		h, t := in.PinnedSource(id)
		if h == "" {
			return nil
		}
		deadline := t.Add(feed.SourceByID(feed.DefaultSources())[id].MaxStaleness)
		if deadline.Before(d.Expires) {
			d.Expires = deadline
		}
		return &SignalRevision{h, t}
	}
	d.KEV, d.EPSS = revision("cisa-kev"), revision("epss")
	if (d.KEV == nil) != (kev == "") || (d.EPSS == nil) != (epss == "") || !d.Expires.After(time.Now()) || !d.KEV.valid("cisa-kev", d) || !d.EPSS.valid("epss", d) {
		return errResearch
	}
	for i := range d.Entries {
		entry := &d.Entries[i]
		if len(entry.Record) > 1<<20 {
			return errResearch
		}
		rec, err := cverecord.Parse(entry.Record)
		if err != nil || !researchID.MatchString(rec.ID) {
			return errResearch
		}
		_, entry.Listed = in.KEV[rec.ID]
		entry.Score = nil
		if s, ok := in.EPSS[rec.ID]; ok {
			entry.Score = &s
		}
	}
	return json.MarshalWrite(out, d)
}
