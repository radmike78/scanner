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
	Job      string               `json:"job_sha256"`
	Tool     string               `json:"tool"`
	Research string               `json:"research"`
	Expires  time.Time            `json:"expires"`
	Targets  map[string][2]string `json:"targets"`
	Inputs   map[string]string    `json:"inputs"`
}

type resolution struct {
	Job     string            `json:"job_sha256"`
	Tool    string            `json:"tool"`
	Version string            `json:"version"`
	Lock    []byte            `json:"lock"`
	SHA     string            `json:"lock_sha256"`
	Files   map[string]string `json:"files"`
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
		Files  map[string][]byte `json:"files"`
		Review struct {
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
	var inputs map[string]string
	var changes []plan.ChangeSet
	var indirect map[string][2]string
	switch {
	case r.Kind == "npm" && r.Tool == "npm":
		p, _, err := plan.CoordinateNode(job.Files, r.Targets)
		if err != nil {
			return nil, refusedProject
		}
		inputs, changes, indirect = p.Inputs, p.Files, p.Transitive
	case r.Kind == "pypi" && r.Tool == "pip":
		p, _, err := plan.CoordinatePEP621(job.Files, r.Targets)
		if err != nil {
			return nil, refusedProject
		}
		inputs, changes, indirect = p.Inputs, p.Files, p.Transitive
	default:
		return nil, refusedProject
	}
	if !maps.Equal(inputs, r.Inputs) || !maps.Equal(indirect, r.Indirect) || len(changes) != len(r.Changes) {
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
	w.project = &Project{pin, r.Tool, r.Research, r.Expires, r.Targets, inputs}
	w.expected = expected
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
	if p == nil || !time.Now().Before(p.Expires) || len(data) > 160<<10 || json.Unmarshal(data, &r, json.RejectUnknownMembers(true)) != nil || r.Job != p.Job || r.Tool != p.Tool || !toolVersion.MatchString(r.Version) || len(r.Lock) == 0 || len(r.Lock) > 96<<10 || hash(r.Lock) != r.SHA {
		return false
	}
	lock := "package-lock.json"
	if p.Tool == "pip" {
		lock = "requirements.lock"
		if len(r.Lock) > 8192 {
			return false
		}
	}
	want := maps.Clone(w.expected)
	want[lock] = r.SHA
	return maps.Equal(want, r.Files)
}
