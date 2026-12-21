package platform

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"os"
	"testing"
	"time"
)

// Exercise actual SQL roles, a fresh cache each cycle and the existing
// signed Syft file review. No new scanner run or disposition is synthesized.
func verifyContinuousFleet(t *testing.T, s, reader, other *Store, plan FleetPlan, key SoftwareAuthority, inbox string) {
	t.Helper()
	ctx := t.Context()
	dir := t.TempDir()
	now := time.Now().UTC().Truncate(time.Second)
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	write := func(n string, b []byte) {
		if err := os.WriteFile(dir+"/"+n, b, 0600); err != nil {
			t.Fatal(err)
		}
	}
	write("research.pem", pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
	activate := func(pin string) { write("research.current", []byte(pin+"\n")) }
	edit := func(b []byte) []byte { return b }
	var contradictory bool
	stage := func(minute int, id string, revision int, listed bool) string {
		raw := []byte(fmt.Sprintf(`{"cveMetadata":{"cveId":%q,"state":"PUBLISHED","datePublished":"2025-01-01T00:00:00Z","dateUpdated":"2025-01-%02dT00:00:00Z"},"containers":{"cna":{}}}`, id, revision))
		record := map[string]any{"record": raw, "source": "cveawg.mitre.org"}
		if id == "CVE-2099-90001" {
			gh := []byte(`[{"ghsa_id":"GHSA-2222-3333-4444","cve_id":"CVE-2099-90001","type":"reviewed","updated_at":"2025-01-01T00:00:00Z","vulnerabilities":[{"package":{"name":"demo","ecosystem":"pip"},"vulnerable_version_range":"< 3","first_patched_version":"3"}]}]`)
			osv := []byte(`{"id":"GHSA-2222-3333-4444","modified":"2025-01-01T00:00:00Z","published":"2025-01-01T00:00:00Z","aliases":["CVE-2099-90001"],"affected":[{"package":{"ecosystem":"PyPI","name":"demo"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"3"}]}],"versions":["2"]}]}`)
			record["github"], record["github_osv"] = gh, [][]byte{edit(osv)}
		}
		d := map[string]any{"schema": "krino.research/v1", "retrieved": now.Add(time.Duration(minute) * time.Minute), "expires": now.Add(time.Hour), "entries": []any{record}}
		if listed {
			d["kev"] = map[string]any{"sha256": fmt.Sprintf("%x", sha256.Sum256(raw)), "published": now.Add(-time.Hour)}
			record["kev_listed"] = !contradictory
		}
		doc, err := json.Marshal(d)
		if err != nil {
			t.Fatal(err)
		}
		digest := fmt.Sprintf("%x", sha256.Sum256(doc))
		write(digest+".json", doc)
		write(digest+".sig", ed25519.Sign(priv, doc))
		activate(digest)
		return digest
	}
	id := "CVE-2099-90001"
	a := stage(-8, id, 2, false)
	if _, err = reader.ResearchFleet(ctx, plan, key, "", dir); err == nil {
		t.Fatal("reader activated revision")
	}
	run := func(n int) FleetTask {
		t.Helper()
		result, err := s.ResearchFleet(ctx, plan, key, inbox, dir)
		if err != nil || result.NewAlerts != n || result.Partial != 1 || len(result.Entries[0].Tasks) != 2 {
			t.Fatal(err, result)
		}
		for _, v := range result.Entries[0].Tasks {
			if v.Advisory == id {
				return v
			}
		}
		t.Fatal("no match")
		return FleetTask{}
	}
	first := run(1)
	if first.Research != a || !first.Held || first.State != "inventory lead" || first.Match == nil || first.Match.Boundary != "3" {
		t.Fatal(first)
	}
	run(0)
	// A second OSV retrieval can reorder keys without revising the advisory.
	edit = func(b []byte) []byte {
		return bytes.Replace(b, []byte(`"ecosystem":"PyPI","name":"demo"`), []byte(`"name":"demo","ecosystem":"PyPI"`), 1)
	}
	b := stage(-7, id, 2, true)
	elevated := run(1)
	if elevated.Research != b || elevated.Priority != "Urgent" || !elevated.Due.Before(first.Due) {
		t.Fatal(elevated)
	}
	run(0)
	if summary, err := reader.ResearchFleet(ctx, plan, key, "", dir); err != nil || summary.Urgent != 2 {
		t.Fatal(summary, err)
	}
	if result, err := s.SoftwareFleet(ctx, plan, key, inbox); err != nil || result.Historical != 2 || result.NewAlerts != 0 {
		t.Fatal("silent fallback", result, err)
	}
	if _, err := other.ResearchFleet(ctx, plan, key, inbox, dir); err == nil {
		t.Fatal("wrong tenant")
	}
	history, historyErr := reader.AcceptedRevisions(ctx, b)
	if historyErr != nil || len(history) < 2 || history[0].Digest != b || history[1].Digest != a || history[0].KEV == nil || history[1].KEV != nil || history[0].EPSS != nil {
		t.Fatal("accepted revision history", history, historyErr)
	}
	delta := RevisionChanges(history, time.Now())
	if history[0].Points[id] == nil || history[0].Points[id].Listed == nil || !*history[0].Points[id].Listed || history[1].Points[id] == nil || history[1].Points[id].Listed != nil || len(delta) == 0 || len(delta[len(delta)-1].Reassess) != 1 || delta[len(delta)-1].Reassess[0] != id {
		t.Fatal("persistent public projection", delta)
	}
	contradictory = true
	stage(-6, id, 2, true)
	if _, err := s.ResearchFleet(ctx, plan, key, inbox, dir); err == nil {
		t.Fatal("identical KEV digest accepted incompatible projection")
	}
	if _, err := reader.AcceptedRevisions(ctx, b); err != nil {
		t.Fatal("rejected projection changed active release", err)
	}
	contradictory = false
	activate(b)
	if _, err := s.AcceptedRevisions(ctx, a); err == nil {
		t.Fatal("accepted superseded history head")
	}
	if items, err := other.AcceptedRevisions(ctx, b); err == nil || len(items) > 0 {
		t.Fatal("exposed foreign revisions")
	}
	var exposed int
	if err := other.db.QueryRowContext(ctx, "SELECT count(*) FROM krino.research_revisions() WHERE pin=$1", b).Scan(&exposed); err == nil && exposed != 0 {
		t.Fatal("foreign history visible through function")
	}
	if _, err := other.db.ExecContext(ctx, "SELECT * FROM krino.research_history"); err == nil {
		t.Fatal("table grant")
	}
	activate(a)
	if _, err = s.ResearchFleet(ctx, plan, key, inbox, dir); err == nil {
		t.Fatal("accepted replay after cache reset")
	}
	edit = func(b []byte) []byte { return bytes.Replace(b, []byte(`"fixed":"3"`), []byte(`"fixed":"4"`), 1) }
	stage(-6, id, 2, false)
	if _, err = s.ResearchFleet(ctx, plan, key, inbox, dir); err == nil {
		t.Fatal("conflicting OSV release accepted at same publisher date")
	}
	activate(b)
	run(0)
	edit = func(b []byte) []byte { return b }
	stage(-6, "CVE-2099-90002", 2, false)
	if result, err := s.ResearchFleet(ctx, plan, key, inbox, dir); err != nil || result.Historical != 1 {
		t.Fatal("omitted lead not retained", result, err)
	}
	stage(-5, id, 1, false)
	if _, err = s.ResearchFleet(ctx, plan, key, inbox, dir); err == nil {
		t.Fatal("omission reset source floor")
	}
	t.Log("Signed fleet renewal, new exact inventory lead, escalation, deduplication, historical retention, cross-tenant rejection and restart rollback protection passed")
}

func TestResearchTransitions(t *testing.T) {
	now := time.Now()
	zero := 0.0
	old := AcceptedRevision{Digest: "a", Expires: now.Add(time.Hour), Points: map[string]*ResearchPoint{
		"same": {Edition: "x"}, "unknown": nil, "omitted": {Edition: "y"}, "zero": {Edition: "y", Score: &zero},
	}}
	latest := AcceptedRevision{Digest: "b", Expires: now.Add(time.Hour), Points: map[string]*ResearchPoint{
		"same": {Edition: "x"}, "unknown": {Edition: "x"}, "added": {Edition: "z"}, "zero": {Edition: "y"},
	}}
	changes := RevisionChanges([]AcceptedRevision{latest, old}, now)
	if len(changes) != 1 || changes[0].Updated != 3 || changes[0].Omitted != 1 || fmt.Sprint(changes[0].Reassess) != "[added omitted unknown zero]" {
		t.Fatal(changes)
	}
}
