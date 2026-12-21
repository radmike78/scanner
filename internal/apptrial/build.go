package apptrial

import (
	"context"
	"encoding/json/v2"
	"regexp"
	"time"
)

// BuildScope is pinned independently of dependency resolution. Only this
// descriptor crosses the console socket, never the runtime or application.
type BuildScope struct {
	Schema  string `json:"schema"`
	Job     string `json:"job_sha256"`
	Source  string `json:"source_sha256"`
	Runtime string `json:"runtime_sha256"`
	Base    string `json:"base_manifest"`
	// Original identifies the application under repair, independently of the
	// runtime used for construction. Older and source-only jobs omit this pin.
	Original string    `json:"original_manifest,omitempty"`
	Entry    string    `json:"entry"`
	Nonce    string    `json:"nonce"`
	Expires  time.Time `json:"expires"`
}

type BuildReceipt struct {
	Components string            `json:"components_sha256"`
	Observed   map[string]string `json:"observed"`
	Unknown    int               `json:"unattributed"`
	Approval   string            `json:"ticket"`
	Pin        string            `json:"build_sha256"`
	Archive    string            `json:"archive_sha256"`
	Manifest   string            `json:"manifest"`
	Layer      string            `json:"layer"`
	Inventory  string            `json:"inventory_sha256"`
	Resolution string            `json:"resolution_sha256"`
	Bytes      int               `json:"bytes"`
	Count      int               `json:"files"`
}

// Build returns a small receipt and a finalizer. Only the worker can commit
// the held artifact after resolving concurrent cancellation under its lock.
type Build func(context.Context, string, func([]byte) bool) (BuildReceipt, func() error, error)

var digest = regexp.MustCompile("^sha256:[0-9a-f]{64}$")
var entryPath = regexp.MustCompile("^[a-zA-Z0-9_][a-zA-Z0-9_./-]{0,179}$")

func (w *Worker) EnableBuild(pin string, raw []byte, run Build) error {
	var scope BuildScope
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.project == nil || w.build != nil || w.current.State != "idle" || run == nil || len(raw) > 4096 || hash(raw) != pin ||
		json.Unmarshal(raw, &scope, json.RejectUnknownMembers(true)) != nil || scope.Schema != "krino.build/v1" ||
		scope.Job != w.project.Job || !hex.MatchString(scope.Source) || !hex.MatchString(scope.Runtime) || !hex.MatchString(scope.Nonce) || !digest.MatchString(scope.Base) || !entryPath.MatchString(scope.Entry) ||
		scope.Original != "" && (!digest.MatchString(scope.Original) || scope.Original == scope.Base) ||
		scope.Expires.After(w.project.Expires) || !time.Now().Before(scope.Expires) {
		return refusedProject
	}
	w.build = &scope
	w.buildPin = pin
	w.construct = run
	w.reset()
	return nil
}

func (w *Worker) candidate(ctx context.Context, ticket string) ([]byte, func() error, error) {
	r, commit, err := w.construct(ctx, ticket, func(b []byte) bool { return w.accepted(b, "resolve") })
	if len(r.Observed) != len(w.project.Targets) || !hex.MatchString(r.Components) || r.Unknown < 0 || r.Unknown > 2048 {
		return nil, nil, refusedProject
	}
	for name := range w.project.Targets {
		switch r.Observed[name] {
		case "observed", "unknown", "different":
		default:
			return nil, nil, refusedProject
		}
	}
	if err != nil || commit == nil || r.Approval != ticket || r.Pin != w.buildPin || !digest.MatchString(r.Manifest) || r.Manifest == w.build.Base || r.Manifest == w.build.Original || !digest.MatchString(r.Layer) || !hex.MatchString(r.Archive) || !hex.MatchString(r.Resolution) || !hex.MatchString(r.Inventory) || r.Bytes < 1 || r.Count < 1 || r.Count > 2048 {
		return nil, nil, refusedProject
	}
	b, err := json.Marshal(r)
	return b, commit, err
}
