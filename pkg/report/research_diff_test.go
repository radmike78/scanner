package report

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestSignedResearchComparison(t *testing.T) {
	now := time.Now().UTC()
	key := newSignedFixture(t)
	media := func(raw []byte) ResearchMedia {
		return ResearchMedia{bytes.NewReader(raw), bytes.NewReader(ed25519.Sign(key.private, raw)), contextHash(raw)}
	}
	compare := func(a, b []byte) (*ResearchDelta, error) {
		return CompareResearch(media(a), media(b), bytes.NewReader(key.public), now)
	}
	prior := publicPack(t, now.Add(-time.Minute))
	edit := func(action func(*researchFile)) []byte {
		var doc researchFile
		if err := json.Unmarshal(publicPack(t, now), &doc); err != nil {
			t.Fatal(err)
		}
		action(&doc)
		return fixtureBytes(t, doc)
	}
	b := publicPack(t, now)
	if d, err := compare(prior, b); err != nil || d.Unchanged != 1 || len(d.Reassess) != 0 || d.PriorExpired {
		t.Fatal("metadata-only renewal", err)
	}
	if d, err := compare(publicPack(t, now.Add(-2*time.Hour)), b); err != nil || d.Unchanged != 0 || !slices.Equal(d.Reassess, []string{researchCase}) || !d.PriorExpired {
		t.Fatal("historical baseline", err)
	}
	missing := edit(func(f *researchFile) { f.Entries[0].NVD = nil })
	if d, err := compare(prior, missing); err != nil || !slices.Equal(d.Omitted, []string{"nvd/" + researchCase}) || len(d.Reassess) != 1 {
		t.Fatal("NVD loss", err)
	}
	updated := edit(func(f *researchFile) {
		f.Entries[0].NVD = bytes.ReplaceAll(f.Entries[0].NVD, []byte("2025-10-21"), []byte("2025-11-21"))
		f.Entries[0].Listed = true
		f.KEV = &SignalRevision{Digest: strings.Repeat("a", 64), Published: now.Add(-time.Hour)}
	})
	d, err := compare(prior, updated)
	if err != nil || !slices.Equal(d.Updated, []string{"kev", "nvd/" + researchCase}) || !slices.Equal(d.Reassess, []string{researchCase}) {
		t.Fatal(d, err)
	}
	raw := string(fixtureBytes(t, d))
	if strings.Contains(raw, "IGNORE") || strings.Contains(raw, "file:") {
		t.Fatal("untrusted text")
	}
	for _, bad := range [][]byte{
		prior,
		publicPack(t, now.Add(time.Minute)),
		edit(func(f *researchFile) {
			f.Entries[0].NVD = bytes.ReplaceAll(f.Entries[0].NVD, []byte("CWE-502"), []byte("CWE-503"))
		}),
		edit(func(f *researchFile) {
			f.Entries[0].Record = bytes.ReplaceAll(f.Entries[0].Record, []byte("2025-10"), []byte("2025-09"))
		}),
		edit(func(f *researchFile) { f.Expires = now }),
	} {
		if _, err := compare(prior, bad); err == nil {
			t.Fatal("invalid candidate")
		}
	}
	first := media(prior)
	first.Pin = contextHash(b)
	if _, err := CompareResearch(first, media(b), bytes.NewReader(key.public), now); err == nil {
		t.Fatal("substituted prior")
	}
	second := media(b)
	second.Signature = bytes.NewReader(ed25519.Sign(key.private, prior))
	if _, err := CompareResearch(media(prior), second, bytes.NewReader(key.public), now); err == nil {
		t.Fatal("substituted signature")
	}
}

func TestResearchRevisionFloors(t *testing.T) {
	t0 := time.Now().UTC().Add(-time.Hour)
	t1 := t0.Add(time.Minute)
	original := &Research{Retrieved: t0, Records: map[string]Record{researchCase: {CVERevision: "1", Updated: t0, Sources: []AdvisorySource{{ID: "OSV/DEBIAN-" + researchCase, Revision: "1", Modified: t0}}}}}
	empty := &Research{Retrieved: t1}
	stamps := original.PublisherStamps()
	rollback := &Research{Retrieved: t1.Add(time.Minute), Records: map[string]Record{researchCase: {CVERevision: "1", Updated: t0, Sources: []AdvisorySource{{ID: "OSV/DEBIAN-" + researchCase, Revision: "2", Modified: t0}}}}}
	if AdvancesResearch(empty, rollback, stamps) {
		t.Fatal("omission allowed a rewritten advisory")
	}
	original.KEV = &SignalRevision{Digest: "a", Published: t0}
	rollback.KEV = original.KEV
	rollback.Records[researchCase] = Record{CVERevision: "1", Updated: t0, Listed: true}
	if AdvancesResearch(original, rollback, stamps) {
		t.Fatal("rewritten KEV projection")
	}
	rollback.KEV = nil
	original.KEV = nil
	original.EPSS = &SignalRevision{Digest: "x", Published: t0}
	rollback.EPSS = original.EPSS
	value := 0.0
	rollback.Records[researchCase] = Record{CVERevision: "1", Updated: t0, Score: &value}
	if AdvancesResearch(original, rollback, stamps) {
		t.Fatal("missing score treated as zero")
	}
}
