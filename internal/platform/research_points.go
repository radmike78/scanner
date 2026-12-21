package platform

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json/v2"
	"regexp"
	"slices"
	"time"

	"github.com/radmike78/scanner/pkg/report"
)

var pointID = regexp.MustCompile("^CVE-[0-9]{4}-[0-9]{4,12}$")

// A nil point represents an older schema with no retained projection. A nil
// KEV or EPSS value is unknown, never an implicit negative or zero.
type ResearchPoint struct {
	Edition string   `json:"edition"`
	Listed  *bool    `json:"kev"`
	Score   *float64 `json:"epss"`
}

func researchStamps(r *report.Research) ([]byte, error) {
	type stamp struct {
		report.SignalRevision
		Facts map[string]any `json:"facts,omitzero"`
	}
	all := make(map[string]stamp)
	for key, item := range r.PublisherStamps() {
		all[key] = stamp{SignalRevision: item}
	}
	for id, rec := range r.Records {
		// Compare the normalized publisher evidence, independent of JSON
		// whitespace, serialization order, and unrelated EPSS/KEV entries.
		content := map[string]string{"cve": rec.CVERevision, "nvd": rec.NVDRevision}
		for _, source := range rec.Sources {
			content["advisory/"+source.ID] = source.Revision
		}
		encoded, err := json.Marshal(content, json.Deterministic(true))
		if err != nil {
			return nil, err
		}
		digest := sha256.Sum256(encoded)
		facts := map[string]any{"edition": hex.EncodeToString(digest[:])}
		if r.KEV != nil {
			facts["kev"] = rec.Listed
		}
		if r.EPSS != nil {
			facts["epss"] = rec.Score
		}
		key := "cve/" + id
		v := all[key]
		v.Facts = facts
		all[key] = v
	}
	return json.Marshal(all)
}

// Both database projections have to describe the same immutable history.
// Never silently mix a competing tenant revision into a signed briefing.
func (s *Store) readResearchPoints(ctx context.Context, history []AcceptedRevision) error {
	rows, err := s.db.QueryContext(ctx, "SELECT pin,points FROM krino.research_points()")
	if err != nil {
		return err
	}
	defer rows.Close()
	i := 0
	for rows.Next() {
		var pin string
		var raw []byte
		if i >= len(history) || rows.Scan(&pin, &raw) != nil || pin != history[i].Digest || len(raw) > 128<<10 {
			return invalid
		}
		h := &history[i]
		if json.Unmarshal(raw, &h.Points, json.RejectUnknownMembers(true)) != nil || len(h.Points) < 1 || len(h.Points) > 256 {
			return invalid
		}
		for id, p := range h.Points {
			if !pointID.MatchString(id) {
				return invalid
			}
			if p == nil {
				continue
			}
			if !researchDigest.MatchString(p.Edition) || (h.KEV == nil) != (p.Listed == nil) || p.Score != nil && (h.EPSS == nil || *p.Score < 0 || *p.Score > 1) {
				return invalid
			}
		}
		i++
	}
	if rows.Err() != nil || i != len(history) {
		return invalid
	}
	return nil
}

func signalEqual[T comparable](a, b *T) bool { return a == b || a != nil && b != nil && *a == *b }

// Reassessments are review hints. Missing records, changed authorities and
// coverage gaps require another look even if the recorded score was zero.
func RevisionChanges(history []AcceptedRevision, now time.Time) []ResearchTransition {
	var result []ResearchTransition
	for i := len(history) - 2; i >= 0; i-- {
		after, before := history[i], history[i+1]
		delta := ResearchTransition{Previous: before.Digest, Current: after.Digest, Retrieved: after.Retrieved, KEV: after.KEV, EPSS: after.EPSS}
		for id, a := range after.Points {
			b := before.Points[id]
			if a == nil || b == nil || a.Edition != b.Edition || !signalEqual(a.Listed, b.Listed) || !signalEqual(a.Score, b.Score) ||
				before.Signer != after.Signer || !now.Before(before.Expires) || (after.EPSS == nil) != (before.EPSS == nil) {
				delta.Updated++
				delta.Reassess = append(delta.Reassess, id)
			}
		}
		for id := range before.Points {
			if _, ok := after.Points[id]; !ok {
				delta.Omitted++
				delta.Reassess = append(delta.Reassess, id)
			}
		}
		slices.Sort(delta.Reassess)
		result = append(result, delta)
	}
	return result
}
