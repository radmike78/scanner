package main

import (
	"bytes"
	"context"
	"encoding/json/v2"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/radmike78/scanner/internal/apptrial"
)

func TestExerciseBoundary(t *testing.T) {
	worker, err := apptrial.New(strings.Repeat("1", 64), strings.Repeat("2", 40), func(ctx context.Context, _ string) ([]byte, error) { return nil, context.Canceled })
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "s")
	l, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	srv := http.Server{Handler: worker, ReadHeaderTimeout: time.Second}
	go func() { _ = srv.Serve(l) }()
	defer srv.Close()
	route := exerciseRoute(path)
	call := func(role, key, body string, status int) apptrial.Record {
		t.Helper()
		method := "POST"
		if body == "" {
			method = "GET"
		}
		req := httptest.NewRequest(method, "/local/exercise", strings.NewReader(body))
		req.Header.Set("X-Local-Role", role)
		req.Header.Set("X-Local-Key", key)
		out := httptest.NewRecorder()
		route(out, req)
		if out.Code != status {
			t.Fatalf("status %d", out.Code)
		}
		if status != 200 {
			return apptrial.Record{}
		}
		var response struct {
			Evidence apptrial.Envelope `json:"evidence"`
		}
		if json.Unmarshal(out.Body.Bytes(), &response) != nil {
			t.Fatal("response")
		}
		r, ok := apptrial.Verify(response.Evidence, worker.Pin())
		if !ok || bytes.Contains(response.Evidence.Payload, []byte(key)) {
			t.Fatal("signature or credential leak")
		}
		return r
	}
	id := strings.Repeat("a", 64)
	other := strings.Repeat("b", 64)
	call("admin", id, "", 403)
	call("analyst", "invalid", "", 403)
	first := call("analyst", id, "", 200)
	act := `{"ticket":"` + first.Ticket + `","op":"request","example":"node"}`
	call("approver", other, act, 403)
	call("analyst", id, strings.Replace(act, "}", `,"tenant":"other"}`, 1), 403)
	next := call("analyst", id, act, 200)
	call("analyst", id, act, 409)
	reject := `{"ticket":"` + next.Ticket + `","op":"reject"}`
	call("analyst", id, reject, 403)
	call("approver", id, reject, 409)
	if call("approver", other, reject, 200).State != "rejected" {
		t.Fatal("request not rejected")
	}
}
