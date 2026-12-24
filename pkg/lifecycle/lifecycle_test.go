package lifecycle

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/radmike78/scanner/pkg/asset"
)

const debian = `[{"cycle":"12","eol":"2028-06-30","support":"2026-06-10","latest":"12.15"},{"cycle":"10","eol":"2024-06-30","support":"2022-09-10","latest":"10.13"}]`
const golang = `[{"cycle":"1.27","eol":false,"latest":"1.27.4"},{"cycle":"1.20","eol":"2024-02-06","latest":"1.20.14"}]`

func server(t *testing.T) func() {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/debian.json"):
			w.Write([]byte(debian))
		case strings.HasSuffix(r.URL.Path, "/go.json"):
			w.Write([]byte(golang))
		default:
			http.NotFound(w, r)
		}
	}))
	old := BaseURL
	BaseURL = srv.URL + "/api/"
	return func() { BaseURL = old; srv.Close() }
}

var now = time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)

func TestReleasesAreJudgedAgainstTheirDates(t *testing.T) {
	defer server(t)()
	a := &asset.Asset{Platform: asset.Platform{Distro: "debian", DistroVersion: "12.2"},
		Binaries: []asset.Binary{{Path: "/app", Language: "go", Toolchain: "go1.20.4"}, {Path: "/tool", Language: "go", Toolchain: "go1.27.1"}}}
	got, gaps := Check(context.Background(), a, Options{CacheDir: t.TempDir(), Now: now})
	if len(gaps) != 0 || len(got) != 3 {
		t.Fatalf("got %+v gaps %v", got, gaps)
	}
	deb, go120, go127 := got[0], got[1], got[2]
	if !deb.Supported || !strings.Contains(deb.Detail, "past regular support (2026-06-10) and in extended support until 2028-06-30") || deb.Latest != "12.15" {
		t.Errorf("debian = %+v", deb)
	}
	if go120.Supported || !strings.Contains(go120.Detail, "stopped receiving security fixes on 2024-02-06") {
		t.Errorf("go 1.20 = %+v", go120)
	}
	if !go127.Supported {
		t.Errorf("go 1.27 = %+v", go127)
	}
}

func TestAnUnknownProductIsAGapNeverSupported(t *testing.T) {
	defer server(t)()
	a := &asset.Asset{Platform: asset.Platform{Distro: "ubuntu", DistroVersion: "22.04"}}
	got, gaps := Check(context.Background(), a, Options{CacheDir: t.TempDir(), Now: now})
	if len(got) != 0 || len(gaps) != 1 {
		t.Errorf("got %+v gaps %v", got, gaps)
	}
}

func TestOfflineUsesTheCache(t *testing.T) {
	stop := server(t)
	dir := t.TempDir()
	a := &asset.Asset{Platform: asset.Platform{Distro: "debian", DistroVersion: "10"}}
	Check(context.Background(), a, Options{CacheDir: dir, Now: now})
	stop()
	got, gaps := Check(context.Background(), a, Options{CacheDir: dir, Offline: true, Now: now})
	if len(gaps) != 0 || len(got) != 1 || got[0].Supported {
		t.Errorf("offline: got %+v gaps %v", got, gaps)
	}
}

const nodejs = `[{"cycle":"22","eol":"2027-04-30","latest":"22.20.0"},{"cycle":"20","eol":"2026-04-30","latest":"20.20.2"}]`
const temurin = `[{"cycle":"21","eol":"2029-12-31","latest":"21.0.11.1+4"},{"cycle":"8","eol":"2030-12-31","latest":"8u472-b08"}]`

// A language runtime that no package manager installed has no package
// database to speak for it. Its own version says whether its release line
// still gets fixes, and whether it is that line's latest release.
func TestARuntimeIsJudgedByItsReleaseLine(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/nodejs.json"):
			w.Write([]byte(nodejs))
		case strings.HasSuffix(r.URL.Path, "/eclipse-temurin.json"):
			w.Write([]byte(temurin))
		case strings.HasSuffix(r.URL.Path, "/go.json"):
			w.Write([]byte(golang))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	old := BaseURL
	BaseURL = srv.URL + "/api/"
	defer func() { BaseURL = old }()

	rt := func(name, version string) asset.Package {
		return asset.Package{Name: name, Version: version, Type: asset.TypeRuntime, Locations: []string{"/usr/local"}}
	}
	a := &asset.Asset{Packages: []asset.Package{
		rt("node", "20.20.2"), rt("node", "22.11.0"), rt("eclipse-temurin", "21.0.9"), rt("eclipse-temurin", "1.8.0_392"), rt("go", "1.27.1"),
		rt("openjdk", "17.0.1"),
		// One the distribution installed is the distribution's to report.
		{Name: "python", Version: "3.9.2", Type: asset.TypeRuntime, ManagedBy: "deb:libpython3.9-dev"},
		{Name: "express", Version: "4.18.2", Type: "npm"},
	}, Binaries: []asset.Binary{{Path: "/usr/local/go/bin/go", Language: "go", Toolchain: "go1.27.1"}}}
	got, gaps := Check(context.Background(), a, Options{CacheDir: t.TempDir(), Now: now})
	if len(got) != 5 {
		t.Fatalf("got %d: %+v\ngaps %v", len(got), got, gaps)
	}
	old20, behind22, java21, java8, toolchain := got[0], got[1], got[2], got[3], got[4]
	if old20.Supported || !old20.Runtime || old20.OS() || !strings.Contains(old20.Detail, "Node.js 20.20.2 in /usr/local stopped receiving security fixes on 2026-04-30") || !strings.Contains(old20.Detail, "Move to a release line that still gets fixes") {
		t.Errorf("node 20 = %+v", old20)
	}
	if !behind22.Supported || !behind22.Behind || !strings.Contains(behind22.Detail, "is behind its own release line: the latest is 22.20.0") || !strings.Contains(behind22.Detail, "supported until 2027-04-30") {
		t.Errorf("node 22 = %+v", behind22)
	}
	// Nothing is said about being behind where the maker's release
	// numbers are not the runtime's own.
	if !java21.Supported || java21.Behind || java8.Behind || java21.Product != "eclipse-temurin" || java21.Cycle != "21" || !strings.Contains(java21.Detail, "latest release 21.0.11.1+4") {
		t.Errorf("java 21 = %+v", java21)
	}
	// Java 8 calls itself 1.8.0, and its releases are numbered their own way.
	if java8.Cycle != "8" || !java8.Supported {
		t.Errorf("java 8 = %+v", java8)
	}
	if toolchain.Product != "go" || toolchain.Cycle != "1.27" {
		t.Errorf("go = %+v", toolchain)
	}
	// The toolchain is reported once, not again for the program it is.
	if len(gaps) != 1 || !strings.Contains(gaps[0], "openjdk 17.0.1 could not be checked") {
		t.Errorf("gaps = %v", gaps)
	}
}

func TestOlderComparesReleaseNumbers(t *testing.T) {
	for _, c := range []struct {
		a, b string
		want bool
	}{{"20.11.0", "20.20.2", true}, {"20.20.2", "20.20.2", false}, {"22.3.0", "22.20.0", true}, {"3.12.10", "3.12.4", false}, {"21.0.9", "21.0.9+10", true}, {"1.27", "1.27.4", true}} {
		if got := older(c.a, c.b); got != c.want {
			t.Errorf("older(%s, %s) = %v", c.a, c.b, got)
		}
	}
}
