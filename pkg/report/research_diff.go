package report

import (
	"bytes"
	"encoding/json/v2"
	"io"
	"maps"
	"slices"
	"strings"
	"time"
)

// PublisherStamps uses the same identifiers and normalized publisher
// timestamps as the PostgreSQL research ledger. An omitted record is not
// permission to forget an earlier floor.
func (r *Research) PublisherStamps() map[string]SignalRevision {
	stamps := map[string]SignalRevision{}
	for name, v := range map[string]*SignalRevision{"kev": r.KEV, "epss": r.EPSS} {
		if v != nil {
			stamps[name] = *v
		}
	}
	for id, v := range r.Records {
		stamps["cve/"+id] = SignalRevision{Digest: v.CVERevision, Published: v.Updated}
		if v.NVD != "" {
			stamps["nvd/"+id] = SignalRevision{Digest: v.NVDRevision, Published: v.Modified}
		}
		for _, a := range v.Sources {
			stamps[id+"/"+a.ID] = SignalRevision{Digest: a.Revision, Published: a.Modified}
		}
	}
	return stamps
}

// AdvancesResearch checks successive authenticated revisions and a retained
// floor. Do not mutate the floor until all acceptance checks have passed.
func AdvancesResearch(old, next *Research, floor map[string]SignalRevision) bool {
	if old == nil || next == nil || !next.Retrieved.After(old.Retrieved) {
		return false
	}
	for key, stamp := range next.PublisherStamps() {
		if prior, ok := floor[key]; ok && (stamp.Published.Before(prior.Published) || stamp.Published.Equal(prior.Published) && stamp.Digest != prior.Digest) {
			return false
		}
	}
	// An identical public signal file must give the same projection for
	// records shared by these two scopes.
	same := func(a, b *SignalRevision) bool { return a != nil && b != nil && a.Digest == b.Digest }
	for id, record := range next.Records {
		if prior, ok := old.Records[id]; ok {
			if same(old.KEV, next.KEV) && record.Listed != prior.Listed || same(old.EPSS, next.EPSS) && !sameScore(record.Score, prior.Score) {
				return false
			}
		}
	}
	return true
}

func sameScore(a, b *float64) bool { return a == b || a != nil && b != nil && *a == *b }

// ResearchMedia contains one pinned revision with a detached signature.
type ResearchMedia struct {
	Document, Signature io.Reader
	Pin                 string
}

// ResearchDelta is a public-only, offline replay hint. A missing entry
// requires review. No application, customer identity or upstream prose is
// included. Neither the index nor its derived facts become active here.
type ResearchDelta struct {
	Schema       string    `json:"schema"`
	Previous     string    `json:"previous_sha256"`
	Next         string    `json:"next_sha256"`
	Signer       string    `json:"signer_sha256"`
	PriorExpired bool      `json:"previous_expired"`
	Expires      time.Time `json:"expires"`
	Updated      []string  `json:"updated_sources"`
	Omitted      []string  `json:"missing_sources"`
	Reassess     []string  `json:"reassess"`
	Unchanged    int       `json:"unchanged"`
}

// CompareResearch authenticates both documents with one externally pinned
// authority. A prior revision may be historical for comparison only. Always
// check the incoming revision at the actual evaluation time.
func CompareResearch(prior, next ResearchMedia, key io.Reader, now time.Time) (*ResearchDelta, error) {
	anchor, err := boundedRead(key, 4096)
	if err != nil {
		return nil, errResearch
	}
	previous, signer, err := authenticate(prior.Document, prior.Signature, bytes.NewReader(anchor), 16<<20)
	var head struct {
		Retrieved time.Time `json:"retrieved"`
	}
	if err != nil || contextHash(previous) != prior.Pin || json.Unmarshal(previous, &head) != nil || head.Retrieved.After(now) {
		return nil, errResearch
	}
	a, err := parseResearch(previous, signer, prior.Pin, head.Retrieved)
	if err != nil {
		return nil, errResearch
	}
	b, err := VerifyResearch(next.Document, next.Signature, bytes.NewReader(anchor), next.Pin, now)
	if err != nil {
		return nil, errResearch
	}
	return ResearchChanges(a, b, now)
}

// ResearchChanges compares two already authenticated snapshots. Consumers
// must verify the active revision and chain separately before using a delta.
func ResearchChanges(a, b *Research, now time.Time) (*ResearchDelta, error) {
	if a == nil || b == nil || a.Signer == "" || a.Signer != b.Signer || b.Retrieved.After(now) || !now.Before(b.Expires) {
		return nil, errResearch
	}
	old, cur := a.PublisherStamps(), b.PublisherStamps()
	if !AdvancesResearch(a, b, old) {
		return nil, errResearch
	}
	d := &ResearchDelta{Schema: "krino.research-diff/v1", Previous: a.Digest, Next: b.Digest, Signer: b.Signer, PriorExpired: !now.Before(a.Expires), Expires: b.Expires}
	ids := map[string]bool{}
	record := func(key string) {
		prefix, suffix, _ := strings.Cut(key, "/")
		switch prefix {
		case "cve", "nvd":
			ids[suffix] = true
		case "kev", "epss": // Per-record impact is compared below.
		default:
			ids[prefix] = true
		}
	}
	for key, item := range cur {
		if old[key].Digest != item.Digest || !old[key].Published.Equal(item.Published) {
			d.Updated = append(d.Updated, key)
			record(key)
		}
	}
	for key := range old {
		if _, ok := cur[key]; !ok {
			d.Omitted = append(d.Omitted, key)
			record(key)
		}
	}
	for id, after := range b.Records {
		before, existed := a.Records[id]
		if !existed || d.PriorExpired || before.Listed != after.Listed || !sameScore(before.Score, after.Score) ||
			(a.KEV == nil) != (b.KEV == nil) || (a.EPSS == nil) != (b.EPSS == nil) || before.Source != after.Source {
			ids[id] = true
		}
		if !ids[id] {
			d.Unchanged++
		}
	}
	slices.Sort(d.Updated)
	slices.Sort(d.Omitted)
	d.Reassess = slices.Sorted(maps.Keys(ids))
	return d, nil
}
