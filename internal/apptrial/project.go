package apptrial

import (
	"encoding/json/v2"
	"errors"
	"maps"
	"reflect"
	"regexp"
	"time"

	"github.com/radmike78/scanner/pkg/plan"
)

// Project is safe for the two local project reviewers. Never send package
// tarballs or source bytes back to the browser or the signed event stream.
type Project struct {
	ImportedLock string               `json:"imported_lock_sha256,omitempty"`
	Modules      map[string]string    `json:"modules,omitempty"`
	Job          string               `json:"job_sha256"`
	Tool         string               `json:"tool"`
	Research     string               `json:"research"`
	Expires      time.Time            `json:"expires"`
	Targets      map[string][2]string `json:"targets"`
	Inputs       map[string]string    `json:"inputs"`
}

type resolution struct {
	Modules map[string][2]string `json:"modules,omitempty"`
	Job     string               `json:"job_sha256"`
	Tool    string               `json:"tool"`
	Version string               `json:"version"`
	Lock    []byte               `json:"lock"`
	SHA     string               `json:"lock_sha256"`
	Files   map[string]string    `json:"files"`
}

var refusedProject = errors.New("invalid or expired project authorization")
var toolVersion = regexp.MustCompile(`^[0-9]{1,8}([.][0-9]{1,8}){1,2}$`)

// NewProject binds the operator pin and rederives every proposed source
// change. The worker cannot accept a new project via the service socket.
func NewProject(image, rev string, run Execute, pin string, raw []byte) (*Worker, error) {
	if len(raw) > 32<<20 || !hex.MatchString(pin) || hash(raw) != pin {
		return nil, refusedProject
	}
	var job struct {
		Files         map[string][]byte `json:"files"`
		CandidateLock []byte            `json:"candidate_lock"`
		Review        struct {
			Maven    []string             `json:"maven_requests"`
			Modules  map[string][2]string `json:"maven_modules"`
			Kind     string               `json:"kind"`
			Tool     string               `json:"tool"`
			Inputs   map[string]string    `json:"inputs"`
			Changes  []plan.ChangeSet     `json:"files"`
			Targets  map[string][2]string `json:"targets"`
			Indirect map[string][2]string `json:"transitive"`
			Research string               `json:"research"`
			Expires  time.Time            `json:"expires"`
			Holds    []string             `json:"holds"`
			Matches  []struct {
				Conflicts []string `json:"conflicts"`
			} `json:"matches"`
		} `json:"review"`
	}
	if json.Unmarshal(raw, &job) != nil {
		return nil, refusedProject
	}
	r := job.Review
	if !hex.MatchString(r.Research) || !time.Now().Before(r.Expires) || len(r.Holds) > 0 || len(r.Targets) < 1 || len(r.Targets) > 32 || len(job.Files) > 32 {
		return nil, refusedProject
	}
	for _, m := range r.Matches {
		if len(m.Conflicts) > 0 {
			return nil, refusedProject
		}
	}
	total := 0
	for n, b := range job.Files {
		total += len(b)
		if len(b) > 256<<10 || total > 1<<20 || len(n) > 180 || hash(b) != r.Inputs[n] {
			return nil, refusedProject
		}
	}
	var inputs, modules map[string]string
	var changes []plan.ChangeSet
	var indirect map[string][2]string
	var nativeCheck func([]byte) bool
	switch {
	case r.Kind == "maven" && r.Tool == "Gradle":
		p, _, err := plan.CoordinateJava(job.Files, r.Targets)
		imported := job.CandidateLock
		if err != nil || !p.GradleImportReady(job.Files) || len(imported) > 96<<10 ||
			p.CompareGradleLocks(map[string][]byte{"gradle.lockfile": job.Files["gradle.lockfile"]}, map[string][]byte{"gradle.lockfile": imported}) != nil {
			return nil, refusedProject
		}
		inputs = make(map[string]string)
		for _, item := range p.Inputs {
			inputs[item.Name] = item.SHA256
		}
		changes, indirect = p.Files, p.GradleTransitive()
		expectedLock := hash(imported)
		nativeCheck = func(data []byte) bool { return hash(data) == expectedLock }
	case r.Kind == "maven" && r.Tool == "Maven":
		p, _, err := plan.CoordinateJava(job.Files, r.Targets)
		if err != nil || p.Tool != "Maven" || !maps.Equal(p.MavenModules, r.Modules) {
			return nil, refusedProject
		}
		modules = make(map[string]string)
		if len(p.MavenModules) == 0 {
			before, e1 := p.MavenRequest(false)
			after, e2 := p.MavenRequest(true)
			if e1 != nil || e2 != nil || len(r.Maven) != 2 || r.Maven[0] != string(before) || r.Maven[1] != string(after) {
				return nil, refusedProject
			}
			modules[hash([]byte("pom.xml"))] = "pom.xml"
		} else {
			if len(r.Maven) > 0 {
				return nil, refusedProject
			}
			for n := range p.MavenModules {
				modules[hash([]byte(n))] = n
			}
		}
		inputs = make(map[string]string)
		for _, item := range p.Inputs {
			inputs[item.Name] = item.SHA256
		}
		changes = p.Files
	case r.Kind == "npm" && (r.Tool == "npm" || r.Tool == "yarn" || r.Tool == "pnpm"):
		p, updated, err := plan.CoordinateNode(job.Files, r.Targets)
		if err != nil || p.Tool != r.Tool {
			return nil, refusedProject
		}
		nativeCheck = p.NativeCheck(updated["package.json"])
		inputs, changes, indirect = p.Inputs, p.Files, p.Transitive
	case r.Kind == "pypi" && r.Tool == "pip":
		p, _, err := plan.CoordinateLockedPython(job.Files, r.Targets)
		if err != nil {
			return nil, refusedProject
		}
		inputs, changes, indirect = p.Inputs, p.Files, p.Transitive
	default:
		return nil, refusedProject
	}
	if (r.Tool != "Gradle" && len(job.CandidateLock) > 0) || !maps.Equal(inputs, r.Inputs) || !maps.Equal(indirect, r.Indirect) || len(changes) != len(r.Changes) {
		return nil, refusedProject
	}
	expected := maps.Clone(inputs)
	for i, edit := range changes {
		if !reflect.DeepEqual(edit, r.Changes[i]) {
			return nil, refusedProject
		}
		expected[edit.Name] = edit.Candidate
	}
	w, err := New(image, rev, run)
	if err != nil {
		return nil, err
	}
	w.project = &Project{Modules: modules, Job: pin, Tool: r.Tool, Research: r.Research, Expires: r.Expires, Targets: r.Targets, Inputs: inputs}
	if r.Tool == "Gradle" {
		w.project.ImportedLock = hash(job.CandidateLock)
	}
	if r.Tool == "Maven" {
		hashed := make(map[string]string)
		for n, h := range expected {
			hashed[hash([]byte(n))] = h
		}
		expected = hashed
	}
	w.expected = expected
	w.nativeCheck = nativeCheck
	w.reset()
	return w, nil
}

// The outer signature only covers a successful resolution if the complete
// source set and lock agree with the authorized job. No application ran.
func (w *Worker) accepted(data []byte, example string) bool {
	if example != "resolve" {
		return validResult(data, example)
	}
	p := w.project
	var r resolution
	if p == nil || !time.Now().Before(p.Expires) || len(data) > 160<<10 || json.Unmarshal(data, &r, json.RejectUnknownMembers(true)) != nil || r.Job != p.Job || r.Tool != p.Tool || !toolVersion.MatchString(r.Version) {
		return false
	}
	if p.Tool == "Maven" {
		if r.Version != "3.9.11" || len(r.Lock) != 0 || r.SHA != "" || len(p.Modules) == 0 || len(r.Modules) != len(p.Modules) || !maps.Equal(r.Files, w.expected) {
			return false
		}
		for id := range p.Modules {
			pair := r.Modules[id]
			if !hex.MatchString(pair[0]) || !hex.MatchString(pair[1]) {
				return false
			}
		}
		return true
	}
	if len(r.Modules) != 0 || len(r.Lock) == 0 || len(r.Lock) > 96<<10 || hash(r.Lock) != r.SHA {
		return false
	}
	if (p.Tool == "yarn" || p.Tool == "pnpm" || p.Tool == "Gradle") && (w.nativeCheck == nil || !w.nativeCheck(r.Lock)) {
		return false
	}
	lock := "package-lock.json"
	if p.Tool == "Gradle" {
		if r.Version != "1.0" {
			return false
		}
		lock = "gradle.lockfile"
	}
	if p.Tool == "pnpm" {
		if r.Version != "11.25.0" {
			return false
		}
		lock = "pnpm-lock.yaml"
	}
	if p.Tool == "yarn" {
		if r.Version != "1.22.22" {
			return false
		}
		lock = "yarn.lock"
	}
	if p.Tool == "pip" {
		lock = "requirements.lock"
		if _, ok := p.Inputs["requirements.txt"]; ok {
			lock = "requirements.txt"
		}
		if len(r.Lock) > 8192 {
			return false
		}
	}
	want := maps.Clone(w.expected)
	want[lock] = r.SHA
	return maps.Equal(want, r.Files)
}
