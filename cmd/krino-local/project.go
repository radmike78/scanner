package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/radmike78/scanner/internal/console"
	"github.com/radmike78/scanner/pkg/kube"
	"github.com/radmike78/scanner/pkg/plan"
	"github.com/radmike78/scanner/pkg/report"
)

type projectRequest struct {
	Reader         string               `json:"reader,omitempty"`
	ReaderIdentity string               `json:"reader_identity,omitempty"`
	Receipt        []byte               `json:"receipt,omitempty"`
	Recorder       string               `json:"recorder,omitempty"`
	TrialPin       string               `json:"trial_pin,omitempty"`
	Container      string               `json:"container,omitempty"`
	Digest         string               `json:"digest,omitempty"`
	Harden         bool                 `json:"harden,omitempty"`
	Kind           string               `json:"kind"`
	Files          map[string][]byte    `json:"files"`
	Hashes         map[string]string    `json:"hashes"`
	Targets        map[string][2]string `json:"targets,omitempty"`
	Authorized     bool                 `json:"authorized"`
}

type projectReview struct {
	GradleImport bool                   `json:"gradle_import,omitempty"`
	Kind         string                 `json:"kind"`
	MavenModules map[string][2]string   `json:"maven_modules,omitempty"`
	Maven        []string               `json:"maven_requests,omitempty"`
	Checks       []string               `json:"checks,omitempty"`
	Tool         string                 `json:"tool,omitempty"`
	LockOnly     map[string][2]string   `json:"transitive,omitempty"`
	Compared     int                    `json:"compared_packages,omitempty"`
	Inputs       map[string]string      `json:"inputs"`
	Files        []plan.ChangeSet       `json:"files"`
	Targets      map[string][2]string   `json:"targets"`
	Holds        []string               `json:"holds,omitempty"`
	Research     string                 `json:"research,omitempty"`
	Expires      time.Time              `json:"expires,omitzero"`
	Matches      []report.PinComparison `json:"matches,omitempty"`
}

var logicalFile = regexp.MustCompile(`^([a-zA-Z0-9_][a-zA-Z0-9_.-]*/){0,6}[a-zA-Z0-9_][a-zA-Z0-9_.-]*$`)
var badProject = errors.New("Use sanitized files with matching fingerprints and distinct relative names. Review requires authorization.")

func (p *projectRequest) valid() bool {
	if p.Reader != "" || p.ReaderIdentity != "" {
		if p.Kind != "routes" && p.Kind != "trial" || p.Reader == "" || len(p.Reader) > 63 || len(p.ReaderIdentity) != 64 {
			return false
		}
	}
	if p.Receipt != nil || p.Recorder != "" {
		if p.Kind != "kubernetes" || p.Container == "" || len(p.Receipt) == 0 || len(p.Receipt) > 8192 || len(p.Recorder) != 64 {
			return false
		}
	}
	if !p.Authorized || len(p.Files) == 0 || len(p.Files) > 32 || len(p.Hashes) != len(p.Files) || len(p.Targets) > 32 {
		return false
	}
	total := 0
	for name, data := range p.Files {
		total += len(data)
		if total > 1<<20 {
			return false
		}
		if len(name) > 180 || !logicalFile.MatchString(name) || strings.Contains(name, "..") || len(data) == 0 || len(data) > 256<<10 || !utf8.Valid(data) || strings.IndexByte(string(data), 0) >= 0 || p.Hashes[name] != fmt.Sprintf("%x", sha256.Sum256(data)) {
			return false
		}
	}
	for pkg, pair := range p.Targets {
		if pkg == "" || len(pkg) > 214 || pair[0] == pair[1] || pair[0] == "" || pair[1] == "" || len(pair[0]) > 128 || len(pair[1]) > 128 {
			return false
		}
	}
	return true
}

// Previews never enter an approval queue. Fingerprints bind uploaded bytes,
// without conferring signer authority on a browser or granting filesystem access.
func (s *localService) project(w http.ResponseWriter, r *http.Request) {
	role := r.Header.Get("X-Local-Role")
	if role != "analyst" || !console.LocalReviewer(role, r.Header.Get("X-Local-Key")) {
		http.Error(w, "Analyst session required", 403)
		return
	}
	select {
	case s.pages <- struct{}{}:
		defer func() { <-s.pages }()
	default:
		http.Error(w, "Workspace busy", 429)
		return
	}
	data, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 2<<20))
	var p projectRequest
	if err != nil || json.Unmarshal(data, &p, json.RejectUnknownMembers(true)) != nil || !p.valid() {
		http.Error(w, badProject.Error(), 400)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	if p.Kind == "trial" || p.Kind == "routes" {
		if p.Container != "" || p.Digest != "" || p.Harden || len(p.Targets) != 0 || len(p.Files) != 3 {
			http.Error(w, "Supply only the plan, observations and signature.", 400)
			return
		}
		var review any
		var e error
		plan, observations, signature := p.Files["plan.json"], p.Files["observations.json"], p.Files["signature.txt"]
		if p.Kind == "routes" {
			review, e = report.ReviewRoutes(plan, observations, signature, p.TrialPin, time.Now().UTC())
		} else {
			review, e = report.ReviewTrial(plan, observations, signature, p.TrialPin, time.Now().UTC())
		}
		if e != nil {
			http.Error(w, "Check the plan fingerprint, approval dates, observer signature and observation scope.", 422)
			return
		}
		if p.Reader != "" {
			p.compareDeployment(w, r.Context(), review)
			return
		}
		send(w, 200, review)
		return
	}
	if p.TrialPin != "" {
		http.Error(w, "Unexpected trial input", 400)
		return
	}
	if p.Kind == "kubernetes" {
		p.manifest(w)
		return
	}
	if p.Container != "" || p.Digest != "" || p.Harden {
		http.Error(w, "Workload options are unavailable for package changes.", 400)
		return
	}
	if mode, found := strings.CutPrefix(p.Kind, "kube-policy-"); found {
		if len(p.Targets) != 0 || len(p.Files) > 16 {
			http.Error(w, "Select one policy and supporting namespace files.", 400)
			return
		}
		if mode == "grants" {
			if len(p.Files) < 2 {
				http.Error(w, "Select the workload and sanitized account records.", 400)
				return
			}
			review, e := kube.ReviewAccount(p.Files)
			if e != nil {
				http.Error(w, "Check the workload namespace, service account, bound roles and authorization review subjects. Use one supported resource per file.", 422)
				return
			}
			send(w, 200, review)
			return
		}
		edit, e := kube.PreviewPolicy(p.Files, mode)
		if e != nil {
			http.Error(w, "No narrow change identified. Check the policy type, namespace, selector, role inputs and workload identity.", 422)
			return
		}
		send(w, 200, edit)
		return
	}
	if p.Kind == "headers" {
		if len(p.Files) != 1 || len(p.Targets) != 0 {
			http.Error(w, "Select a single sanitized header capture.", 400)
			return
		}
		for _, raw := range p.Files {
			review, e := report.ReviewHeaders(raw)
			if e != nil {
				http.Error(w, "Use sanitized krino.headers/v1 JSON and only supported header names. Exclude credentials.", 422)
				return
			}
			send(w, 200, review)
		}
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	now := time.Now().UTC()
	index, _ := s.research.Load(ctx, s.db, s.contextRoot, now, true)
	review, err := p.review(index, time.Now().UTC())
	if err != nil {
		http.Error(w, err.Error(), 422)
		return
	}
	send(w, 200, review)
}

func (p *projectRequest) review(index *report.Research, now time.Time) (*projectReview, error) {
	view := &projectReview{Kind: p.Kind, Inputs: p.Hashes, Targets: p.Targets}
	if len(p.Targets) == 0 {
		return nil, errors.New("Add at least one package change.")
	}
	switch p.Kind {
	case "npm":
		result, _, err := plan.CoordinateNode(p.Files, p.Targets)
		if err != nil {
			return nil, errors.New("Check exact package pins and provide one supported lock. Use npm v3 for workspaces, or pnpm v9 or Yarn Classic for a single manifest.")
		}
		view.Files = result.Files
		view.LockOnly = result.Transitive
		view.Tool = result.Tool
		view.Checks = []string{"Resolve the full lock offline and reject unplanned dependency changes. Test every affected workspace."}
		if result.Tool != "npm" {
			view.Checks = []string{"Reproduce the native lock offline and verify each archive with SHA-512. Test the hoisted npm installation against the native dependency graph."}
		}
	case "maven":
		result, _, err := plan.CoordinateJava(p.Files, p.Targets)
		if err != nil {
			return nil, errors.New("Check group:artifact, version pins and module relationships. Use one Maven or Gradle project.")
		}
		view.Files = result.Files
		view.Tool, view.Checks = result.Tool, result.Checks
		view.MavenModules = result.MavenModules
		view.GradleImport = result.GradleImportReady(p.Files)
		if view.GradleImport {
			view.LockOnly = result.GradleTransitive()
			view.Checks = append(view.Checks, "Supply an approved Gradle lock regenerated offline. Include every changed transitive dependency in your targets. The builder verifies both graphs and compiles with JDK 21 without executing Gradle scripts.")
		}
		if result.ResolverReady && result.Tool == "Maven" {
			before, e1 := result.MavenRequest(false)
			after, e2 := result.MavenRequest(true)
			if e1 == nil && e2 == nil {
				view.Maven = []string{string(before), string(after)}
			}
		}
	case "linux":
		result, _, err := plan.CoordinateLinux(p.Files, p.Targets)
		if err != nil {
			return nil, errors.New("Check the pinned base, package versions and supported recipe syntax.")
		}
		view.Files = result.Files
		view.Tool, view.Compared = result.Manager, result.ComparedPackages
		view.Checks = []string{"Rebuild from the approved base. Compare the package transaction and check application startup and service health."}
	case "pypi":
		_, pyproject := p.Files["pyproject.toml"]
		_, locked := p.Files["requirements.lock"]
		if pyproject || locked || bytes.Contains(p.Files["requirements.txt"], []byte("--hash")) {
			result, _, err := plan.CoordinateLockedPython(p.Files, p.Targets)
			if err != nil {
				return nil, errors.New("Use one direct manifest and one matching SHA-256 lock. Check exact pins and bounded ranges such as >=1.0,<2 in the manifest and constraints. Both versions must fit every range.")
			}
			view.Files, view.LockOnly, view.Compared = result.Files, result.Transitive, result.Compared
		} else {
			view.Files = p.pythonChanges()
		}
		view.Tool = "pip"
		view.Checks = []string{"Resolve the dependency graph from approved wheels. Regenerate hash locks and run client and service tests."}
	default:
		return nil, badProject
	}
	if view.Files == nil {
		view.Files = []plan.ChangeSet{}
	}
	if len(view.Files) == 0 && len(view.LockOnly) == 0 {
		return nil, errors.New("No consistent edit. Check exact versions, conflicting pins and unsupported syntax.")
	}
	if p.Kind == "linux" {
		view.Holds = append(view.Holds, "Vendor support and distribution backports require matching repository evidence.")
	} else if index == nil || now.Before(index.Retrieved) || !now.Before(index.Expires) {
		view.Holds = append(view.Holds, "Current signed package research is unavailable. Replacement risk is unknown.")
	} else {
		view.Research, view.Expires = index.Digest, index.Expires
		view.Matches = index.ComparePins(p.Kind, p.Targets, now)
		for _, m := range view.Matches {
			if len(m.Conflicts) > 0 {
				view.Holds = append(view.Holds, "Do not use "+m.Package+" "+m.Target+". The replacement conflicts with an advisory version list or a corroborated affected range.")
			}
		}
	}
	return view, nil
}

func (p *projectRequest) pythonChanges() []plan.ChangeSet {
	inputs := map[string][]byte{}
	matched := map[string]bool{}
	var changes []plan.ChangeSet
	for name, data := range p.Files {
		input := plan.SourceInput{Name: name, SHA256: p.Hashes[name]}
		inputs[input.SHA256] = data
		var edits []plan.Edit
		for target, pair := range p.Targets {
			if e := input.Preview(data, "pypi", target, pair[0], pair[1]); e != nil {
				edits = append(edits, *e)
				matched[target] = true
			}
		}
		c := input.Combine(data, edits)
		if c == nil {
			return nil
		}
		changes = append(changes, *c)
	}
	if len(matched) != len(p.Targets) {
		return nil
	}
	proposal, _ := plan.CoordinatePython(inputs, changes)
	if proposal == nil {
		return nil
	}
	return proposal.Files
}
