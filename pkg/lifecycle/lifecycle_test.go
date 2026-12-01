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
