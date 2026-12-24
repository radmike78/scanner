package threat

import (
	"bytes"
	"compress/gzip"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/radmike78/scanner/pkg/finding"
)

// source is a stand-in for the three publishers, over HTTPS as they are.
type source struct {
	srv   *httptest.Server
	down  atomic.Bool
	calls atomic.Int64
	// euTotal is the count the EU list claims to hold.
	euTotal int
}

func kevDoc(at time.Time, cves ...string) string {
	var items []string
	for _, c := range cves {
		items = append(items, fmt.Sprintf(`{"cveID":%q,"dateAdded":"2026-12-01","dueDate":"2026-12-22"}`, c))
	}
	return fmt.Sprintf(`{"dateReleased":%q,"count":%d,"vulnerabilities":[%s]}`, at.Format(time.RFC3339), len(cves), strings.Join(items, ","))
}

func epssDoc(at time.Time) []byte {
	var b bytes.Buffer
	w := gzip.NewWriter(&b)
	fmt.Fprintf(w, "#model_version:v2025.03.14,score_date:%s\ncve,epss,percentile\nCVE-2026-0001,0.4,0.9\n", at.Format(time.RFC3339))
	w.Close()
	return b.Bytes()
}

func publishers(t *testing.T) *source {
	t.Helper()
	s := &source{euTotal: 3}
	now := time.Now().UTC()
	s.srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.calls.Add(1)
		if s.down.Load() {
			http.Error(w, "down", http.StatusServiceUnavailable)
			return
		}
		switch r.URL.Path {
		case "/kev":
			fmt.Fprint(w, kevDoc(now.Add(-time.Hour), "CVE-2026-0001"))
		case "/epss":
			w.Write(epssDoc(now))
		case "/eu":
			if r.URL.Query().Get("exploited") != "true" || r.URL.Query().Get("size") != "100" {
				http.Error(w, "bad query", http.StatusBadRequest)
				return
			}
			switch r.URL.Query().Get("page") {
			case "0":
				fmt.Fprintf(w, `{"total":%d,"items":[
				 {"id":"EUVD-2026-5001","aliases":"CVE-2026-0001\nGHSA-aaaa-bbbb-cccc\n","exploitedSince":"Dec 23, 2026, 12:00:00 AM"},
				 {"id":"EUVD-2026-5002","aliases":"CVE-2026-0002\n","exploitedSince":"Dec 1, 2026, 12:00:00 AM"}]}`, s.euTotal)
			case "1":
				fmt.Fprintf(w, `{"total":%d,"items":[{"id":"EUVD-2025-77","aliases":"GHSA-xxxx-yyyy-zzzz\n"}]}`, s.euTotal)
			default:
				fmt.Fprintf(w, `{"total":%d,"items":[]}`, s.euTotal)
			}
		default:
			http.NotFound(w, r)
		}
	}))
	transport = s.srv.Client().Transport
	t.Cleanup(func() { transport = nil; s.srv.Close() })
	return s
}

func (s *source) options(dir string) Options {
	return Options{KEV: s.srv.URL + "/kev", EPSS: s.srv.URL + "/epss", EUVD: s.srv.URL + "/eu?exploited=true", Dir: dir}
}

func saved(in *Intel) map[string]bool {
	out := map[string]bool{}
	for _, st := range in.States(time.Now().UTC()) {
		out[st.SourceID] = st.Saved
	}
	return out
}

// A scan with a connection keeps a copy of what it read. A later scan
// without one uses the copy, and says that it did.
func TestACopyIsKeptForAScanWithNoConnection(t *testing.T) {
	s, dir := publishers(t), t.TempDir()

	in := LoadWith(t.Context(), s.options(dir))
	if len(in.Loaded) != 3 || len(in.Missing) != 0 || len(in.KEV) != 1 || len(in.EPSS) != 1 || len(in.EU) != 2 {
		t.Fatalf("with a connection: %s", in.Summary())
	}
	if got := saved(in); got["cisa-kev"] || got["epss"] || got["euvd"] {
		t.Errorf("a fresh read is reported as a saved copy: %v", got)
	}
	for _, f := range []string{"kev.json", "epss.csv.gz", "euvd-exploited.json"} {
		if st, err := os.Stat(filepath.Join(dir, "attack-data", f)); err != nil || st.Mode().Perm()&0o077 != 0 {
			t.Errorf("%s: %v %v", f, st, err)
		}
	}

	// Offline: nothing is asked of the network, and nothing is lost.
	before := s.calls.Load()
	o := s.options(dir)
	o.Offline = true
	in = LoadWith(t.Context(), o)
	if s.calls.Load() != before {
		t.Error("an offline scan connected to a publisher")
	}
	if len(in.KEV) != 1 || len(in.EPSS) != 1 || len(in.EU) != 2 || len(in.Missing) != 0 {
		t.Fatalf("offline: %s", in.Summary())
	}
	if got := saved(in); !got["cisa-kev"] || !got["epss"] {
		t.Errorf("offline copies are not marked as saved: %v", got)
	}
	if !strings.Contains(in.Summary(), "CISA KEV (1 records) [saved copy, published ") {
		t.Errorf("summary = %s", in.Summary())
	}

	// The publishers do not answer: the same.
	s.down.Store(true)
	in = LoadWith(t.Context(), s.options(dir))
	if len(in.KEV) != 1 || len(in.EPSS) != 1 || len(in.EU) != 2 || len(in.Missing) != 0 {
		t.Fatalf("publishers down: %s", in.Summary())
	}

	// Without a directory nothing is kept, and offline means none.
	o = s.options("")
	o.Offline = true
	if in = LoadWith(t.Context(), o); len(in.Loaded) != 0 || strings.Count(in.Summary(), "offline mode") != 3 {
		t.Errorf("no directory: %s", in.Summary())
	}
}

func TestOfflineWithNothingSavedSaysSo(t *testing.T) {
	s := publishers(t)
	o := s.options(t.TempDir())
	o.Offline = true
	in := LoadWith(t.Context(), o)
	if len(in.Loaded) != 0 || strings.Count(in.Summary(), "no copy has been saved yet") != 3 || s.calls.Load() != 0 {
		t.Fatalf("%s (%d calls)", in.Summary(), s.calls.Load())
	}
	// Each is a source that was wanted and is missing, not one nobody asked for.
	if states := in.States(time.Now().UTC()); len(states) != 3 || states[0].LastError == "" {
		t.Errorf("states = %+v", states)
	}
}

// An old copy is used, with its age on the record. One too old to say
// anything about the present is not.
func TestHowOldASavedCopyMayBe(t *testing.T) {
	s := publishers(t)
	now := time.Now().UTC()
	for days, want := range map[int]bool{10: true, 29: true, 31: false, 90: false} {
		dir := t.TempDir()
		at := now.Add(-time.Duration(days) * 24 * time.Hour)
		if err := os.MkdirAll(filepath.Join(dir, "attack-data"), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "attack-data", "kev.json"), []byte(kevDoc(at, "CVE-2026-0001")), 0o600); err != nil {
			t.Fatal(err)
		}
		o := Options{KEV: s.srv.URL + "/kev", Dir: dir, Offline: true}
		in := LoadWith(t.Context(), o)
		if (len(in.KEV) == 1) != want {
			t.Errorf("a copy %d days old: used = %v (%s)", days, len(in.KEV) == 1, in.Summary())
		}
		states := in.States(now)
		if want && (len(states) != 1 || !states[0].Saved || !states[0].LastSuccess.Equal(at.Truncate(time.Second))) {
			t.Errorf("a copy %d days old: state = %+v", days, states)
		}
		if !want && !strings.Contains(in.Summary(), "more than 30 days old") {
			t.Errorf("a copy %d days old: %s", days, in.Summary())
		}
	}
}

func TestTheEUListMarksWhatItCallsExploited(t *testing.T) {
	s, dir := publishers(t), t.TempDir()
	in := LoadWith(t.Context(), Options{EUVD: s.srv.URL + "/eu?exploited=true", Dir: dir})
	if len(in.EU) != 2 || in.EU["CVE-2026-0001"].ID != "EUVD-2026-5001" || in.EU["CVE-2026-0002"].Since.Format("2006-01-02") != "2026-12-01" {
		t.Fatalf("EU = %+v (%s)", in.EU, in.Summary())
	}
	out := in.Apply([]finding.Finding{{RuleID: "CVE-2026-0002"}, {RuleID: "CVE-2026-9999"}, {RuleID: "cve-2026-0001"}})
	if th := out[0].Threat; !th.EUExploited || th.EUVDID != "EUVD-2026-5002" || th.KEV || !th.Exploited() || th.ExploitedBy() != "the EU Vulnerability Database" {
		t.Errorf("threat = %+v", th)
	}
	if out[1].Threat.Exploited() || !out[2].Threat.EUExploited {
		t.Errorf("others = %+v %+v", out[1].Threat, out[2].Threat)
	}
	// Read once a morning, not once a scan.
	before := s.calls.Load()
	if again := LoadWith(t.Context(), Options{EUVD: s.srv.URL + "/eu?exploited=true", Dir: dir}); len(again.EU) != 2 || s.calls.Load() != before {
		t.Errorf("the list was fetched again within hours: %d calls", s.calls.Load()-before)
	}
	if st := in.States(time.Now().UTC()); len(st) != 1 || st[0].SourceID != "euvd" || st[0].Records != 2 || st[0].Snapshot == "" {
		t.Errorf("states = %+v", st)
	}
}

// A list that stops half way is not a shorter list. It is a failed read.
func TestAnIncompleteEUListIsNotUsed(t *testing.T) {
	s := publishers(t)
	s.euTotal = 400
	in := LoadWith(t.Context(), Options{EUVD: s.srv.URL + "/eu?exploited=true", Dir: t.TempDir()})
	if len(in.EU) != 0 || !strings.Contains(in.Summary(), "EU Vulnerability Database (source unavailable or invalid)") {
		t.Fatalf("%s", in.Summary())
	}
}

func TestTheEUDatabasesDates(t *testing.T) {
	for in, want := range map[string]string{
		"Dec 23, 2026, 12:00:00 AM":     "2026-12-23",
		"Nov 3, 2021, 12:00:00\u202fAM": "2021-11-03",
		"2026-01-05T10:00:00Z":          "2026-01-05",
		"":                              "0001-01-01",
		"yesterday":                     "0001-01-01",
	} {
		if got := euTime(in).Format("2006-01-02"); got != want {
			t.Errorf("%q = %s", in, got)
		}
	}
}
