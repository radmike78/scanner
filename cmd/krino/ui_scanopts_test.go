package main

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"

	plain "github.com/radmike78/scanner/pkg/explain"
)

// What krino assess takes on the command line beyond the thing to scan,
// a scan started from the page takes too, and only in the forms allowed.
func TestAScanFromThePageTakesTheSameOptions(t *testing.T) {
	var mu sync.Mutex
	var ran [][]string
	u := startUI(t, t.TempDir(), func(_ context.Context, args []string, _ io.Writer, done func(*plain.Report) error) error {
		mu.Lock()
		ran = append(ran, append([]string(nil), args...))
		mu.Unlock()
		return done(uiReport())
	})
	u.signIn()
	code, body := u.do("POST", "/api/scans", `{"kind":"image","target":"registry.example/shop/web:1.0","options":{"platform":"linux/arm64","matters":"High","max_images":5,"skip_namespaces":["kube-system"]}}`, nil)
	if code != http.StatusAccepted {
		t.Fatalf("a scan with options was answered %d: %s", code, body)
	}
	var started struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal([]byte(body), &started); err != nil {
		t.Fatal(err)
	}
	sc := u.wait(started.ID, "done")
	if sc.Options == nil || sc.Options.Platform != "linux/arm64" || sc.Options.Matters != "high" {
		t.Fatalf("the scan does not say what it was run with: %+v", sc.Options)
	}
	mu.Lock()
	got := strings.Join(ran[0], " ")
	mu.Unlock()
	if !strings.Contains(got, "--platform linux/arm64") || !strings.Contains(got, "--mission high") {
		t.Fatalf("the scan was not given what was chosen: %s", got)
	}
	// One image has nothing to count and no namespace: those are dropped,
	// not passed on.
	if strings.Contains(got, "--max-images") || strings.Contains(got, "--skip-namespace") {
		t.Fatalf("an image scan was given options meant for a cluster: %s", got)
	}

	// Nothing reaches the scan that is not in one of the forms allowed.
	for _, bad := range []string{
		`{"platform":"--db=/tmp/x"}`,
		`{"platform":"linux/amd64 --offline"}`,
		`{"matters":"critical"}`,
		`{"max_images":-1}`,
		`{"max_images":1000000}`,
		`{"skip_namespaces":["--file=/etc/passwd"]}`,
		`{"unknown":true}`,
	} {
		if code, _ := u.do("POST", "/api/scans", `{"kind":"image","target":"registry.example/shop/web:1.0","options":`+bad+`}`, nil); code != http.StatusBadRequest {
			t.Fatalf("options %s were answered %d", bad, code)
		}
	}
	mu.Lock()
	defer mu.Unlock()
	if len(ran) != 1 {
		t.Fatalf("%d scans ran; refused options started some", len(ran))
	}
}

func TestScanOptionsAreKeptToTheKindOfScan(t *testing.T) {
	o := &scanOptions{Platform: " linux/arm64 ", Matters: "LOW", MaxImages: 40, SkipNamespaces: []string{"kube-system", " monitoring ", "kube-system", ""}}
	if err := o.tidy("cluster"); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(o.args(), " "); got != "--mission low --max-images 40 --skip-namespace kube-system --skip-namespace monitoring" {
		t.Fatalf("a cluster scan is given: %s", got)
	}
	o = &scanOptions{Platform: "linux/arm64", MaxImages: 40, SkipNamespaces: []string{"kube-system"}}
	if err := o.tidy("registry"); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(o.args(), " "); got != "--platform linux/arm64 --max-images 40" {
		t.Fatalf("a registry scan is given: %s", got)
	}
	var none *scanOptions
	if err := none.tidy("image"); err != nil || none.args() != nil || none.kept() != nil {
		t.Fatal("no options are not nothing")
	}
}
