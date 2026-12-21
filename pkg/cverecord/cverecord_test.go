package cverecord

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/radmike78/scanner/pkg/finding"
)

// The fixture is the real CVE record for the xz backdoor, as the CVE service
// served it. CISA's ADP container on it says exploitation none, automatable
// yes, technical impact total; the CNA says CWE-506.
func TestParseReadsCISAAssessmentAndWeakness(t *testing.T) {
	raw, err := os.ReadFile("testdata/CVE-2024-3094.json")
	if err != nil {
		t.Fatal(err)
	}
	r, err := Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	if r.ID != "CVE-2024-3094" {
		t.Errorf("id = %q", r.ID)
	}
	if len(r.CWEs) == 0 || r.CWEs[0] != "CWE-506" {
		t.Errorf("cwes = %v, want CWE-506 first", r.CWEs)
	}
	if !strings.HasPrefix(r.CVSS31, "CVSS:3.1/AV:N") {
		t.Errorf("cvss31 = %q", r.CVSS31)
	}
	if r.CISA == nil {
		t.Fatal("CISA assessment not read")
	}
	if r.CISA.Exploitation != "none" || r.CISA.Automatable != "yes" || r.CISA.TechnicalImpact != "total" {
		t.Errorf("CISA = %+v", *r.CISA)
	}
	if r.CISA.Assessor != "CISA-ADP" || r.CISA.AssessedAt.IsZero() {
		t.Errorf("assessor/time not kept: %+v", *r.CISA)
	}
}

func TestParseNormalizesPoC(t *testing.T) {
	raw := `{"cveMetadata":{"cveId":"CVE-2099-0001"},"containers":{"cna":{
	  "references":[{"url":"https://www.exploit-db.com/exploits/1","tags":[]},{"url":"https://example.com/x","tags":["exploit"]},{"url":"https://example.com/blog"}]},
	  "adp":[{"providerMetadata":{"shortName":"CISA-ADP"},"metrics":[{"other":{"type":"ssvc","content":{"options":[{"Exploitation":"public poc"},{"Automatable":"no"},{"Technical Impact":"partial"}]}}}]}]}}`
	r, err := Parse([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	if r.CISA.Exploitation != "poc" {
		t.Errorf("exploitation = %q, want poc", r.CISA.Exploitation)
	}
	if len(r.ExploitRefs) != 2 {
		t.Errorf("exploit refs = %v: want the exploit-db link and the tagged one, not the blog", r.ExploitRefs)
	}
}

func TestEnrichCachesAndWorksOffline(t *testing.T) {
	raw, _ := os.ReadFile("testdata/CVE-2024-3094.json")
	var hits int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&hits, 1)
		if strings.HasSuffix(r.URL.Path, "CVE-2024-3094") {
			w.Write(raw)
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()
	old := BaseURL
	BaseURL = srv.URL + "/api/cve/"
	defer func() { BaseURL = old }()

	dir := t.TempDir()
	fs := []finding.Finding{
		{RuleID: "CVE-2024-3094", Asset: "a"},
		{RuleID: "CVE-2024-3094", Asset: "b"}, // same CVE twice: one fetch
		{RuleID: "CVE-2099-9999", Asset: "a"},
		{RuleID: "GHSA-xxxx-yyyy-zzzz", Asset: "a"}, // not a CVE: not fetched
	}
	now := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	res := Enrich(context.Background(), fs, Options{CacheDir: dir, Now: now})
	if hits != 2 {
		t.Errorf("fetched %d times, want 2 (each CVE once)", hits)
	}
	if _, ok := res.Records["CVE-2024-3094"]; !ok {
		t.Fatal("record missing")
	}
	if len(res.Gaps) != 1 || !strings.Contains(res.Gaps[0], "CVE-2099-9999") {
		t.Errorf("gaps = %v: the unpublished CVE must be reported, not dropped", res.Gaps)
	}
	if res.State.LastSuccess.IsZero() {
		t.Error("partial success must still record a success")
	}

	// Offline, from the cache, without touching the network.
	atomic.StoreInt32(&hits, 0)
	off := Enrich(context.Background(), fs, Options{CacheDir: dir, Offline: true, Now: now.Add(30 * 24 * time.Hour)})
	if hits != 0 {
		t.Errorf("offline run made %d requests", hits)
	}
	if _, ok := off.Records["CVE-2024-3094"]; !ok {
		t.Error("offline run did not use the cached record")
	}

	got := Apply(fs, res.Records)
	if got[0].Threat.CISA == nil || got[0].Threat.CISA.TechnicalImpact != "total" {
		t.Errorf("CISA assessment not applied: %+v", got[0].Threat)
	}
	if len(got[0].Weaknesses) == 0 || got[0].Threat.CVSSVector == "" || got[0].Severity != finding.SeverityCritical {
		t.Errorf("weakness/vector/severity not filled from the record: %+v", got[0])
	}
}

func TestApplyNeverOverwritesAdvisoryVector(t *testing.T) {
	f := finding.Finding{RuleID: "CVE-1", Severity: finding.SeverityLow,
		Threat: finding.Threat{CVSSVector: "CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N", CVSSBase: 1.6}}
	got := Apply([]finding.Finding{f}, map[string]Record{"CVE-1": {CVSS31: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}})
	if got[0].Threat.CVSSVector != f.Threat.CVSSVector || got[0].Severity != finding.SeverityLow {
		t.Errorf("the distro's own vector was replaced by the CNA's: %+v", got[0])
	}
}

func TestOfflineIdentityBinding(t *testing.T) {
	dir := t.TempDir()
	for _, body := range []string{`{"id":"CVE-2024-1111","fetched":"2026-01-01T00:00:00Z"}`, `{"id":"CVE-2024-2222","fetched":"2099-01-01T00:00:00Z"}`} {
		if err := os.WriteFile(dir+"/CVE-2024-2222.json", []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
		if _, _, err := load(t.Context(), dir, "CVE-2024-2222", Options{Offline: true, Now: time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)}); err == nil {
			t.Fatal("unbound or future record accepted")
		}
	}
}

// The CVE's own words are what turn "openssl security update" into something
// a person can read. They are published text: bounded, flattened to one
// line, and stripped of control characters before they travel anywhere.
func TestParseKeepsThePublishedDescription(t *testing.T) {
	raw := []byte(`{"cveMetadata":{"cveId":"CVE-2026-0001","state":"PUBLISHED","datePublished":"2026-03-01T10:00:00"},
	 "containers":{"cna":{"title":"Heap overflow\u202e in TLS","descriptions":[
	  {"lang":"es","value":"desbordamiento"},
	  {"lang":"en-US","value":"A crafted\nhandshake\toverflows   a buffer.\u0007"}]}}}`)
	r, err := Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	if r.Title != "Heap overflow in TLS" || r.Description != "A crafted handshake overflows a buffer." {
		t.Errorf("title %q, description %q", r.Title, r.Description)
	}
	if r.Published.IsZero() || r.V != recordVersion {
		t.Errorf("published %v, version %d", r.Published, r.V)
	}
	long, _ := Parse([]byte(`{"cveMetadata":{"cveId":"CVE-2026-0002"},"containers":{"cna":{"descriptions":[{"lang":"en","value":"` + strings.Repeat("x", 5000) + `"}]}}}`))
	if n := len([]rune(long.Description)); n > maxDescription+1 {
		t.Errorf("description kept %d characters", n)
	}

	fs := Apply([]finding.Finding{{RuleID: "CVE-2026-0001", Title: "Red Hat Security Advisory: openssl security update"}}, map[string]Record{"CVE-2026-0001": r})
	if fs[0].VulnTitle != r.Title || fs[0].VulnSummary != r.Description || !strings.HasPrefix(fs[0].Title, "Red Hat") {
		t.Errorf("the CVE's words go beside the advisory's, not over them: %+v", fs[0])
	}
}

// A record cached before descriptions were read is fetched again when the
// network is there, and used as it is when it is not.
func TestAnOlderCachedRecordIsRefreshed(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		_, _ = w.Write([]byte(`{"cveMetadata":{"cveId":"CVE-2026-0001"},"containers":{"cna":{"descriptions":[{"lang":"en","value":"Fresh."}]}}}`))
	}))
	defer srv.Close()
	old := BaseURL
	BaseURL = srv.URL + "/"
	defer func() { BaseURL = old }()

	dir := t.TempDir()
	now := time.Now().UTC()
	if err := os.MkdirAll(dir+"/cve", 0o750); err != nil {
		t.Fatal(err)
	}
	stale := `{"id":"CVE-2026-0001","fetched":"` + now.Add(-time.Hour).Format(time.RFC3339) + `"}`
	if err := os.WriteFile(dir+"/cve/CVE-2026-0001.json", []byte(stale), 0o600); err != nil {
		t.Fatal(err)
	}
	fs := []finding.Finding{{RuleID: "CVE-2026-0001"}}

	off := Enrich(context.Background(), fs, Options{CacheDir: dir, Offline: true, Now: now})
	if len(off.Records) != 1 || hits.Load() != 0 {
		t.Fatalf("offline must use the older record without fetching: %d records, %d fetches", len(off.Records), hits.Load())
	}
	on := Enrich(context.Background(), fs, Options{CacheDir: dir, Now: now})
	if on.Records["CVE-2026-0001"].Description != "Fresh." || hits.Load() != 1 {
		t.Fatalf("online must re-read a record from an older format: %+v, %d fetches", on.Records["CVE-2026-0001"], hits.Load())
	}
	again := Enrich(context.Background(), fs, Options{CacheDir: dir, Now: now})
	if again.Records["CVE-2026-0001"].Description != "Fresh." || hits.Load() != 1 {
		t.Fatalf("the refreshed record should now come from the cache: %d fetches", hits.Load())
	}
}
