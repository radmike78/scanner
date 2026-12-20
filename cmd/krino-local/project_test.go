package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"strings"
	"testing"
)

func projectCall(t *testing.T, p projectRequest, role string) *httptest.ResponseRecorder {
	t.Helper()
	data, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest("POST", "/local/project", bytes.NewReader(data))
	req.Header.Set("X-Local-Role", role)
	req.Header.Set("X-Local-Key", strings.Repeat("2", 64))
	w := httptest.NewRecorder()
	s := localService{contextRoot: t.TempDir(), pages: make(chan struct{}, 2)}
	s.project(w, req)
	return w
}
func testSource(kind, name, source, pkg string) projectRequest {
	return projectRequest{Kind: kind, Authorized: true, Files: map[string][]byte{name: []byte(source)}, Hashes: map[string]string{name: fmt.Sprintf("%x", sha256.Sum256([]byte(source)))}, Targets: map[string][2]string{pkg: {"1.0.0", "1.0.1"}}}
}
func TestProjectReview(t *testing.T) {
	for _, p := range []projectRequest{
		testSource("pypi", "requirements.in", "# withheld\nclient==1.0.0\n", "client"),
		testSource("maven", "build.gradle", "dependencies {\n implementation 'org.example:client:1.0.0'\n}\n", "org.example:client"),
	} {
		w := projectCall(t, p, "analyst")
		if w.Code != 200 || strings.Contains(w.Body.String(), "withheld") || !strings.Contains(w.Body.String(), "candidate_sha256") || !strings.Contains(w.Body.String(), "unavailable") {
			t.Fatal(w.Code, w.Body.String())
		}
		if projectCall(t, p, "approver").Code != 403 {
			t.Fatal("wrong role")
		}
		p.Authorized = false
		if projectCall(t, p, "analyst").Code != 400 {
			t.Fatal("consent")
		}
		p.Authorized = true
		p.Hashes["foreign"] = strings.Repeat("b", 64)
		if projectCall(t, p, "analyst").Code != 400 {
			t.Fatal("substitution")
		}
	}
	p := testSource("pypi", "requirements.txt", "client==1.0.0", "other")
	if projectCall(t, p, "analyst").Code != 422 {
		t.Fatal("wrong input")
	}
	p.Files["requirements.txt"][1] = 'a'
	if projectCall(t, p, "analyst").Code != 400 {
		t.Fatal("changed bytes")
	}
}
