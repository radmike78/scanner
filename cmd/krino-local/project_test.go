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

func TestProjectPythonInterval(t *testing.T) {
	p := testSource("pypi", "requirements.in", "client>=0.9,<2  # withheld\n", "client")
	lock := []byte("client==1.0.0 --hash=sha256:" + strings.Repeat("a", 64) + "\n")
	p.Files["requirements.lock"] = lock
	p.Hashes["requirements.lock"] = fmt.Sprintf("%x", sha256.Sum256(lock))
	w := projectCall(t, p, "analyst")
	var r projectReview
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &r) != nil || len(r.Files) != 1 || len(r.Files[0].Edits) != 1 ||
		r.Files[0].Edits[0].Before != "0.9" || r.Targets["client"][0] != "1.0.0" || len(r.Holds) == 0 || strings.Contains(w.Body.String(), "withheld") {
		t.Fatal(w.Code, w.Body.String())
	}
	p.Targets["client"] = [2]string{"1.0.0", "2.0.0"}
	if projectCall(t, p, "analyst").Code != 422 {
		t.Fatal("upper bound bypassed")
	}
}

func TestManifestReviewRoute(t *testing.T) {
	original := "apiVersion: v1\nkind: Pod\nmetadata: {name: ai, namespace: lab}\nspec:\n  containers:\n  - name: api\n    image: registry.example/models/vllm-openai@sha256:" + strings.Repeat("2", 64) + "\n    env: [{name: TEST, value: withheld}]\n    securityContext: {privileged: true}\n"
	p := testSource("kubernetes", "workload.yaml", original, "unused")
	p.Targets = nil
	p.Harden = true
	p.Container = "api"
	w := projectCall(t, p, "analyst")
	var result manifestComparison
	if w.Code != 200 || strings.Contains(w.Body.String(), "withheld") || json.Unmarshal(w.Body.Bytes(), &result) != nil || result.Candidate == nil || !result.Original.AI || result.Candidate.SHA256 != result.Change.CandidateSHA256 || len(result.Change.RollbackPatch) == 0 {
		t.Fatal("missing bound comparison", w.Code)
	}
	p.Container = "other"
	w = projectCall(t, p, "analyst")
	result = manifestComparison{}
	if json.Unmarshal(w.Body.Bytes(), &result) != nil || result.Hold == "" || result.Candidate != nil || result.Change != nil || result.Original == nil {
		t.Fatal("missing change hold")
	}
	if projectCall(t, p, "approver").Code != 403 {
		t.Fatal("unauthorized manifest")
	}
	p = testSource("headers", "capture.json", `{"schema":"krino.headers/v1","application":"payments","transport":"https","status":200,"audience":"browser","complete":true,"headers":[{"name":"Content-Type","value":"text/html"}]}`, "unused")
	p.Targets = nil
	w = projectCall(t, p, "analyst")
	if w.Code != 200 || !strings.Contains(w.Body.String(), "payments") || strings.Contains(w.Body.String(), "text/html") {
		t.Fatal("unbounded header projection", w.Code)
	}
}

func TestTrialAccess(t *testing.T) {
	p := testSource("trial", "plan.json", "{}", "other")
	p.Targets = nil
	if projectCall(t, p, "approver").Code != 403 || projectCall(t, p, "analyst").Code != 400 {
		t.Fatal("role or missing observations")
	}
	for _, n := range []string{"observations.json", "signature.txt"} {
		p.Files[n] = p.Files["plan.json"]
		p.Hashes[n] = p.Hashes["plan.json"]
	}
	if projectCall(t, p, "analyst").Code != 422 {
		t.Fatal("invalid signature")
	}
	p.Files["plan.json"] = []byte("{ }")
	if projectCall(t, p, "analyst").Code != 400 {
		t.Fatal("digest changed")
	}
}
