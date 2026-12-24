package redhatoval

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"
)

func fixture(t *testing.T) []byte {
	t.Helper()
	raw, err := os.ReadFile("testdata/rhel-8.oval.xml")
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// The definitions name binary packages, and the module stream where it
// matters. Patches are not kept, and nothing after the definitions is
// read: the fixture's tests section is not even well-formed.
func TestUnfixedDefinitionsAreReadByPackageAndStream(t *testing.T) {
	defs, err := Parse(bytes.NewReader(fixture(t)))
	if err != nil {
		t.Fatal(err)
	}
	if len(defs) != 2 {
		t.Fatalf("%d definitions kept: %+v", len(defs), defs)
	}
	ix := &Index{Major: "8", Defs: defs}
	ix.build()
	// What Red Hat says is NOT affected is published in the same class,
	// written so that it can never hold. It is not an unfixed flaw.
	if ix.Has("CVE-2017-3737") || ix.Has("CVE-2026-0003") || len(ix.Lookup("openssl-libs", "")) != 0 || len(ix.Lookup("zlib", "")) != 0 {
		t.Fatalf("what is not affected was taken as unfixed: %+v", ix.byCVE)
	}
	if !ix.Has("CVE-2021-28861") || !ix.Has("CVE-2026-155100") || ix.Has("CVE-2026-0001") || ix.Has("CVE-2026-0002") {
		t.Fatalf("what the index has: %+v", ix.byCVE)
	}
	// The Python 3.8 module's packages are named. The python3-six every
	// RHEL 8 system has, from a source of the same name, is not.
	if refs := ix.Lookup("python3-six", ""); len(refs) != 0 {
		t.Errorf("python3-six: %+v", refs)
	}
	refs := ix.Lookup("python38-six", "python38:3.8:8100020231010:abc")
	if len(refs) != 1 || refs[0].CVE != "CVE-2021-28861" || refs[0].Impact != "moderate" || refs[0].CVSS != "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:H/I:N/A:N" ||
		refs[0].Title != "python: open redirection vulnerability in lib/http/server.py may lead to information disclosure" {
		t.Errorf("python38-six: %+v", refs)
	}
	// A stream the definition names is required; another stream's build
	// of the same name is not it.
	if refs := ix.Lookup("python2", "python27:2.7:8100020231010:abc"); len(refs) != 1 || refs[0].Module != "python27:2.7" {
		t.Errorf("python2 in its stream: %+v", refs)
	}
	if refs := ix.Lookup("python2", ""); len(refs) != 0 {
		t.Errorf("python2 outside any stream: %+v", refs)
	}
	if refs := ix.Lookup("python2", "python36:3.6:1:x"); len(refs) != 0 {
		t.Errorf("python2 in another stream: %+v", refs)
	}
	// The resolution is the component's own, by source name.
	d := ix.Lookup("libsolv", "")[0]
	if d.State("libsolv") != "Fix deferred" || d.State("something-else") != "Fix deferred" {
		t.Errorf("libsolv: %q", d.State("libsolv"))
	}
	py := ix.Lookup("python38-six", "")[0]
	if py.State("python-six", "python38-six") != "Affected" || py.State("python27") != "Will not fix" || py.State("unknown") != "Affected" {
		t.Errorf("states: %+v", py.States)
	}
}

// A file that is not laid out one element to a line is read all the
// same, as XML from start to finish.
func TestAFileLaidOutAnotherWayIsStillRead(t *testing.T) {
	oneLine := strings.ReplaceAll(strings.Split(string(fixture(t)), "<tests>")[0], "\n", " ") + "</oval_definitions>"
	defs, err := Parse(strings.NewReader(oneLine))
	if err != nil {
		t.Fatal(err)
	}
	if len(defs) != 2 || defs[0].CVE != "CVE-2021-28861" || len(defs[0].Groups["python27:2.7"]) != 1 {
		t.Fatalf("%+v", defs)
	}
	for _, bad := range []string{"", "not xml at all", "<oval_definitions><definitions><definition class=\"vulnerability\"><metadata>"} {
		if defs, err := Parse(strings.NewReader(bad)); err == nil && len(defs) != 0 {
			t.Errorf("%q gave %+v", bad, defs)
		}
	}
}

func TestTheIndexIsKeptAndRefreshedOnlyWhenTheFileChanges(t *testing.T) {
	packed, err := os.ReadFile("testdata/rhel-8-including-unpatched.oval.xml.bz2")
	if err != nil {
		t.Fatal(err)
	}
	served, unchanged, fail := 0, 0, false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/RHEL8/rhel-8-including-unpatched.oval.xml.bz2" {
			http.NotFound(w, r)
			return
		}
		if fail {
			http.Error(w, "down", http.StatusBadGateway)
			return
		}
		if r.Header.Get("If-None-Match") == `"v1"` {
			unchanged++
			w.WriteHeader(http.StatusNotModified)
			return
		}
		served++
		w.Header().Set("ETag", `"v1"`)
		w.Write(packed)
	}))
	defer srv.Close()
	old := BaseURL
	BaseURL = srv.URL + "/"
	defer func() { BaseURL = old }()

	dir := t.TempDir()
	if ix, err := Load(dir, "8"); ix != nil || err != nil {
		t.Fatalf("with nothing there: %v %v", ix, err)
	}
	ix, err := Update(context.Background(), dir, "8", Options{MaxAge: time.Hour})
	if err != nil || ix.Len() != 2 || served != 1 {
		t.Fatalf("first update: %v, %d definitions, served %d", err, ix.Len(), served)
	}
	if info, err := os.Stat(dir + "/" + fileName("8")); err != nil || info.Mode().Perm()&0o077 != 0 {
		t.Errorf("the index file: %v %v", err, info)
	}
	// Young enough: the server is not asked.
	if _, err := Update(context.Background(), dir, "8", Options{MaxAge: time.Hour}); err != nil || served != 1 || unchanged != 0 {
		t.Errorf("a young index: %v, served %d, asked %d", err, served, unchanged)
	}
	// Old: asked, told nothing changed, not downloaded again.
	if ix, err := Update(context.Background(), dir, "8", Options{MaxAge: time.Nanosecond}); err != nil || served != 1 || unchanged != 1 || ix.Len() != 2 {
		t.Errorf("an unchanged file: %v, served %d, asked %d", err, served, unchanged)
	}
	// A failed refresh leaves what there was, and says so.
	fail = true
	ix, err = Update(context.Background(), dir, "8", Options{MaxAge: time.Nanosecond})
	if err == nil || ix == nil || ix.Len() != 2 {
		t.Errorf("a failed refresh: %v %v", err, ix)
	}
	loaded, err := Load(dir, "8")
	if err != nil || loaded.Len() != 2 || len(loaded.Lookup("libsolv", "")) != 1 {
		t.Errorf("read back: %v %+v", err, loaded)
	}
	if _, err := Update(context.Background(), dir, "../../etc", Options{}); err == nil {
		t.Error("a release that is not a release was accepted")
	}
	if ix, err := Load(dir, "../8"); ix != nil || err != nil {
		t.Errorf("a release that is not a release was looked for: %v %v", ix, err)
	}
}
