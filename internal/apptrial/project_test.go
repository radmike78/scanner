package apptrial

import (
	"context"
	"encoding/json/v2"
	"maps"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/radmike78/scanner/pkg/plan"
)

func TestPinnedProject(t *testing.T) {
	now := time.Now().UTC()
	files := map[string][]byte{
		"pyproject.toml":    []byte("[project]\nname='shop'\nversion='1.0.0'\ndependencies=['catalog==1.0.0']\n"),
		"requirements.lock": []byte("catalog==1.0.0 --hash=sha256:" + strings.Repeat("b", 64) + "\n"),
	}
	targets := map[string][2]string{"catalog": {"1.0.0", "1.0.1"}}
	p, candidate, err := plan.CoordinatePEP621(files, targets)
	if err != nil {
		t.Fatal(err)
	}
	review := map[string]any{"inputs": p.Inputs, "files": p.Files, "kind": "pypi", "tool": "pip", "research": hash([]byte("controlled test")), "targets": targets, "expires": now.Add(5 * time.Minute)}
	raw := func() []byte {
		b, err := json.Marshal(map[string]any{"files": files, "review": review, "pins": map[string]string{}})
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	image, rev := strings.Repeat("a", 64), strings.Repeat("c", 40)
	run := func(context.Context, string) ([]byte, error) { return nil, nil }
	data := raw()
	w, err := NewProject(image, rev, run, hash(data), data)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := NewProject(image, rev, run, image, data); err == nil {
		t.Fatal("wrong operator pin")
	}
	for field, bad := range map[string]any{"expires": now, "holds": []string{"unsupported"}, "research": "absent", "files": []any{}, "matches": []any{map[string]any{"conflicts": []string{"hold"}}}} {
		broken := maps.Clone(review)
		broken[field] = bad
		b, _ := json.Marshal(map[string]any{"files": files, "review": broken})
		if _, err := NewProject(image, rev, run, hash(b), b); err == nil {
			t.Fatalf("accepted invalid %s", field)
		}
	}
	actor := hash([]byte("A"))
	request := func(w *Worker, at time.Time) bool {
		return w.update(Action{"request", w.current.Ticket, "resolve"}, "analyst", actor, at)
	}
	disabled, err := New(image, rev, run)
	if err != nil || request(disabled, now) || request(w, now.Add(time.Hour)) {
		t.Fatal("missing or expired authorization")
	}
	var receipt string
	for i := 0; i < 16; i++ {
		recorder := httptest.NewRecorder()
		w.ServeHTTP(recorder, httptest.NewRequest("GET", "/session", nil))
		if recorder.Code != 200 || i > 0 && recorder.Body.String() != receipt {
			t.Fatal("refresh changed the signed receipt")
		}
		receipt = recorder.Body.String()
	}
	ticket := w.current.Ticket
	if !request(w, now) || w.current.Ticket == ticket || !w.current.Until.Equal(now.Add(5*time.Minute)) {
		t.Fatal("request")
	}
	approve := Action{"approve", w.current.Ticket, ""}
	if w.update(approve, "approver", actor, now) || w.update(approve, "approver", image, now.Add(time.Hour)) {
		t.Fatal("self approval or stale replay")
	}
	lock := []byte("catalog==1.0.1 --hash=sha256:" + strings.Repeat("c", 64) + "\n")
	result := resolution{Job: hash(data), Tool: "pip", Version: "26.2.2", Lock: lock, SHA: hash(lock), Files: map[string]string{"pyproject.toml": hash(candidate["pyproject.toml"]), "requirements.lock": hash(lock)}}
	accept := func(r resolution) bool { b, _ := json.Marshal(r); return w.accepted(b, "resolve") }
	if !accept(result) {
		t.Fatal("rejected matching result")
	}
	for _, mutate := range []func(*resolution){
		func(r *resolution) { r.Job = image }, func(r *resolution) { r.Tool = "npm" }, func(r *resolution) { r.Lock = []byte("substitute") },
		func(r *resolution) { r.Files["pyproject.toml"] = image }, func(r *resolution) { delete(r.Files, "requirements.lock") },
	} {
		bad := result
		bad.Files = maps.Clone(result.Files)
		mutate(&bad)
		if accept(bad) {
			t.Fatal("accepted mismatched solver output")
		}
	}
}

func TestMavenModuleScope(t *testing.T) {
	doc := []byte("<project><dependencies><dependency><groupId>lab</groupId><artifactId>client</artifactId><version>1.0.0</version></dependency></dependencies></project>")
	files := map[string][]byte{"pom.xml": doc}
	targets := map[string][2]string{"lab:client": {"1.0.0", "1.2.0"}}
	p, _, err := plan.CoordinateJava(files, targets)
	if err != nil {
		t.Fatal(err)
	}
	before, e1 := p.MavenRequest(false)
	after, e2 := p.MavenRequest(true)
	if e1 != nil || e2 != nil {
		t.Fatal(e1, e2)
	}
	review := map[string]any{"kind": "maven", "tool": "Maven", "files": p.Files, "targets": targets, "inputs": map[string]string{"pom.xml": hash(doc)}, "research": hash(doc), "expires": time.Now().UTC().Add(time.Hour), "maven_requests": []string{string(before), string(after)}}
	create := func() (*Worker, error) {
		data, err := json.Marshal(map[string]any{"review": review, "files": files})
		if err != nil {
			t.Fatal(err)
		}
		return NewProject(hash(doc), strings.Repeat("a", 40), func(context.Context, string) ([]byte, error) { return nil, nil }, hash(data), data)
	}
	w, err := create()
	if err != nil {
		t.Fatal(err)
	}
	id := hash([]byte("pom.xml"))
	output := map[string]any{"job_sha256": w.project.Job, "tool": "Maven", "version": "3.9.11", "files": map[string]string{id: p.Files[0].Candidate}, "modules": map[string][2]string{id: {hash(before), hash(after)}}}
	accept := func() bool { b, _ := json.Marshal(output); return w.accepted(b, "resolve") }
	if !accept() {
		t.Fatal("expected module rejected")
	}
	output["modules"] = map[string][2]string{hash(doc): {hash(before), hash(after)}}
	if accept() {
		t.Fatal("substituted module")
	}
	review["maven_requests"] = []string{string(after), string(before)}
	if _, err := create(); err == nil {
		t.Fatal("swapped Maven graphs")
	}
}

func TestImportedGradleLock(t *testing.T) {
	original := []byte("lab:client:1.0.0=compileClasspath,runtimeClasspath\nlab:lib:1.0.0=compileClasspath,runtimeClasspath\nempty=\n")
	candidate := []byte(strings.ReplaceAll(string(original), "1.0.0", "1.0.1"))
	files := map[string][]byte{"build.gradle": []byte("dependencies { implementation 'lab:client:1.0.0' }"), "gradle.lockfile": original}
	targets := map[string][2]string{"lab:client": {"1.0.0", "1.0.1"}, "lab:lib": {"1.0.0", "1.0.1"}}
	p, _, err := plan.CoordinateJava(files, targets)
	if err != nil || !p.GradleImportReady(files) {
		t.Fatal(err)
	}
	review := map[string]any{"kind": "maven", "tool": "Gradle", "inputs": map[string]string{"build.gradle": hash(files["build.gradle"]), "gradle.lockfile": hash(original)}, "targets": targets, "files": p.Files, "research": hash(original), "expires": time.Now().UTC().Add(time.Hour)}
	worker := func(lock []byte) (*Worker, error) {
		raw, e := json.Marshal(map[string]any{"files": files, "review": review, "candidate_lock": lock})
		if e != nil {
			t.Fatal(e)
		}
		return NewProject(hash(original), strings.Repeat("f", 40), func(context.Context, string) ([]byte, error) { return nil, nil }, hash(raw), raw)
	}
	if _, err := worker(candidate); err == nil {
		t.Fatal("accepted omitted transitive changes")
	}
	review["transitive"] = p.GradleTransitive()
	if _, err := worker(original); err == nil {
		t.Fatal("accepted unchanged lock")
	}
	w, err := worker(candidate)
	if err != nil {
		t.Fatal(err)
	}
	for _, lock := range [][]byte{candidate, original} {
		output := resolution{Job: w.project.Job, Tool: "Gradle", Version: "1.0", Lock: lock, SHA: hash(lock), Files: map[string]string{"build.gradle": p.Files[0].Candidate, "gradle.lockfile": hash(lock)}}
		raw, _ := json.Marshal(output)
		if w.accepted(raw, "resolve") != (hash(lock) == hash(candidate)) {
			t.Fatal("unexpected lock decision")
		}
	}
}
