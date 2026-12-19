package main

import (
	"context"
	"crypto/rand"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/radmike78/scanner/internal/automation"
)

// The image workflow starts this harness on a disposable runner only.
// There is no registry or assessment database in this job. Those lists are
// empty. Authentication, approval, worker and evidence checks are real.
func TestBuildBrowser(t *testing.T) {
	root := os.Getenv("KRINO_IMAGE_BROWSER")
	if root == "" {
		t.Skip("requires disposable image job")
	}
	raw, e := os.ReadFile("../../deploy/evaluation/sample.json")
	if e != nil {
		t.Fatal(e)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/local/build", automation.BuildGate(root, "evaluation", nil))
	mux.HandleFunc("/local/jobs", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, `{"jobs":[],"limit":48,"sampling":{},"role":%q}`, r.Header.Get("X-Local-Role"))
	})
	mux.HandleFunc("/local/campaigns", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"rows":[],"saved":0,"other":0,"as_of":"2026-01-01T00:00:00Z"}`)
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, "[]") })
	socket := filepath.Join(t.TempDir(), "build.sock")
	listener, e := net.Listen("unix", socket)
	if e != nil {
		t.Fatal(e)
	}
	process := &http.Server{Handler: mux, ReadHeaderTimeout: 2 * time.Second}
	go process.Serve(listener)
	defer process.Close()
	transport := &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "unix", socket)
	}}
	l, e := net.Listen("tcp", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	port := strconv.Itoa(l.Addr().(*net.TCPAddr).Port)
	key := func() string {
		b := make([]byte, 32)
		if _, err := rand.Read(b); err != nil {
			t.Fatal(err)
		}
		return fmt.Sprintf("%x", b)
	}
	a, b := key(), key()
	handler, e := dashboard(raw, port, a, b, transport)
	if e != nil {
		t.Fatal(e)
	}
	server := &http.Server{Handler: handler, ReadHeaderTimeout: 2 * time.Second}
	go server.Serve(l)
	defer server.Close()
	marker := filepath.Join(root, "control", "session")
	if e = os.WriteFile(marker, []byte(port+" "+a+" "+b), 0600); e != nil {
		t.Fatal(e)
	}
	defer os.Remove(marker)
	for range 600 {
		if _, e = os.Stat(marker); os.IsNotExist(e) {
			return
		}
		time.Sleep(time.Second)
	}
	t.Fatal("console test expired")
}
