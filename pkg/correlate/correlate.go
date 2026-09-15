// Package correlate joins static inventory to runtime observation.
//
// This is the layer the product exists for. Image scanning says "412 CVEs".
// Correlation says "9 of those are in code this workload actually loaded, 2 of
// them in a process that serves a listening port, and one package here is not
// in the image at all". Everything else in the system is table stakes that
// Trivy, Grype and Falco already do well.
//
// Two rules are load-bearing and easy to get wrong:
//
//  1. Absence of evidence is not evidence of absence. An asset no agent has
//     reported on is Unobserved, never "unused". Demoting a finding requires
//     positive coverage.
//  2. A lossy window proves nothing. If the agent shed load or dropped events
//     during the observation window, packages without evidence stay Unobserved.
package correlate

import (
	"sort"
	"strings"
	"time"

	"github.com/radmike78/scanner/pkg/asset"
	"github.com/radmike78/scanner/pkg/finding"
	"github.com/radmike78/scanner/pkg/runtimeevent"
)

// Coverage is what the agents actually saw for one asset.
type Coverage struct {
	AssetID     string    `json:"asset_id"`
	Observed    bool      `json:"observed"`
	Lossy       bool      `json:"lossy"`
	Events      int       `json:"events"`
	WindowStart time.Time `json:"window_start,omitempty"`
	WindowEnd   time.Time `json:"window_end,omitempty"`
	// LearnMode is true when every batch for this asset came from an agent
	// still baselining. Evidence is still collected; alerts are not routed.
	LearnMode bool `json:"learn_mode"`
}

// Duration is the observed window length, used to decide whether coverage has
// run long enough to justify demoting a finding.
func (c Coverage) Duration() time.Duration {
	if c.WindowStart.IsZero() || c.WindowEnd.IsZero() {
		return 0
	}
	return c.WindowEnd.Sub(c.WindowStart)
}

// Result holds correlated evidence, keyed by asset and package.
type Result struct {
	Coverage map[string]Coverage `json:"coverage"`
	// Evidence is keyed by assetID + "|" + packageID.
	Evidence map[string][]finding.Evidence `json:"evidence"`
	// Unmatched counts events whose path could not be attributed to a package:
	// a high ratio usually means an inventory gap, not a quiet workload.
	Unmatched map[string]int `json:"unmatched,omitempty"`
	// drift marks asset|package keys whose package was not in the parent image.
	drift map[string]bool
}

func key(assetID, pkgID string) string { return assetID + "|" + pkgID }

// MinCoverage is how long an asset must be observed before absence of evidence
// is allowed to demote a finding. Shorter windows see only steady state and
// miss startup paths, cron jobs and error handlers.
const MinCoverage = 24 * time.Hour

// Correlate attaches runtime evidence from agent batches to the packages of a
// graph. It does not mutate the graph.
func Correlate(g *asset.Graph, batches []runtimeevent.Batch) *Result {
	res := &Result{
		Coverage:  map[string]Coverage{},
		Evidence:  map[string][]finding.Evidence{},
		Unmatched: map[string]int{},
		drift:     map[string]bool{},
	}
	if g == nil {
		return res
	}
	idx := g.ByID()
	for _, a := range idx {
		for _, p := range a.Packages {
			if p.Origin == asset.OriginDrift {
				res.drift[key(a.ID, p.ID)] = true
			}
		}
	}

	// Path index per asset, with the longest paths first so that a match on a
	// specific file beats a match on a directory a package also claims.
	paths := map[string]map[string][]asset.Package{}
	for id, a := range idx {
		paths[id] = a.PackagesByPath()
	}

	for _, b := range batches {
		for _, ev := range b.Events {
			aid := ev.Subject.AssetID
			res.observe(aid, b)
			// Watching a running container is also coverage of the image it
			// came from: findings are recorded against the image, so without
			// this the correlation would never demote anything.
			for _, anc := range g.Ancestors(aid) {
				res.observe(anc.ID, b)
			}

			pkgs, kind, path := attribute(paths[aid], ev)
			if len(pkgs) == 0 {
				if path != "" {
					res.Unmatched[aid]++
				}
				continue
			}
			for _, p := range pkgs {
				e := finding.Evidence{
					Kind:      kind,
					Path:      path,
					Process:   processName(ev),
					FirstSeen: ev.WallTime,
					LastSeen:  ev.WallTime,
					Count:     1,
					AgentID:   b.Agent.ID,
					Node:      b.Agent.Node,
				}
				if ev.Socket != nil {
					e.Port = ev.Socket.LocalPort
					if ev.Socket.PeerIP != "" {
						e.Peer = ev.Socket.PeerIP
					}
				}
				res.add(aid, p.ID, e)
				// Propagate to ancestors: evidence observed on a running
				// container is evidence about the image it came from, which is
				// where most findings are recorded.
				for _, anc := range g.Ancestors(aid) {
					for _, ap := range anc.Packages {
						if samePackage(ap, p) {
							res.add(anc.ID, ap.ID, e)
						}
					}
				}
			}
		}
	}
	res.compact()
	return res
}

func (r *Result) observe(assetID string, b runtimeevent.Batch) {
	cov := r.Coverage[assetID]
	cov.AssetID = assetID
	cov.Observed = true
	cov.Events++
	if b.Lossy() {
		cov.Lossy = true
	}
	if b.Agent.Mode == runtimeevent.ModeLearn {
		cov.LearnMode = true
	} else {
		cov.LearnMode = false
	}
	cov.WindowStart = earliest(cov.WindowStart, b.WindowStart)
	cov.WindowEnd = latest(cov.WindowEnd, b.WindowEnd)
	r.Coverage[assetID] = cov
}

func (r *Result) add(assetID, pkgID string, e finding.Evidence) {
	k := key(assetID, pkgID)
	r.Evidence[k] = append(r.Evidence[k], e)
}

// compact merges repeated evidence of the same kind on the same path into one
// record with a count and a time range. Without this, a chatty process produces
// tens of thousands of identical rows.
func (r *Result) compact() {
	for k, list := range r.Evidence {
		merged := map[string]*finding.Evidence{}
		var order []string
		for _, e := range list {
			mk := string(e.Kind) + "|" + e.Path + "|" + e.Process
			cur, ok := merged[mk]
			if !ok {
				cp := e
				merged[mk] = &cp
				order = append(order, mk)
				continue
			}
			cur.Count += e.Count
			cur.FirstSeen = earliest(cur.FirstSeen, e.FirstSeen)
			cur.LastSeen = latest(cur.LastSeen, e.LastSeen)
			if cur.Port == 0 {
				cur.Port = e.Port
			}
		}
		out := make([]finding.Evidence, 0, len(order))
		for _, mk := range order {
			out = append(out, *merged[mk])
		}
		sort.SliceStable(out, func(i, j int) bool { return rank(out[i].Kind) > rank(out[j].Kind) })
		r.Evidence[k] = out
	}
}

// attribute maps an event to the packages that own the file it touched.
func attribute(pathIdx map[string][]asset.Package, ev runtimeevent.Event) ([]asset.Package, finding.EvidenceKind, string) {
	switch ev.Kind {
	case runtimeevent.KindProcessExec:
		p := ev.Process.Exe
		return lookup(pathIdx, p), finding.EvidenceExecuted, p
	case runtimeevent.KindLibraryLoad:
		p := filePath(ev)
		return lookup(pathIdx, p), finding.EvidenceLoaded, p
	case runtimeevent.KindFileOpen:
		p := filePath(ev)
		return lookup(pathIdx, p), finding.EvidenceOpened, p
	case runtimeevent.KindSocketListen, runtimeevent.KindSocketAccept:
		// The listening process's own binary carries the exposure.
		p := ev.Process.Exe
		return lookup(pathIdx, p), finding.EvidenceListening, p
	case runtimeevent.KindSocketConnect:
		p := ev.Process.Exe
		return lookup(pathIdx, p), finding.EvidenceEgress, p
	default:
		return nil, "", ""
	}
}

func lookup(pathIdx map[string][]asset.Package, p string) []asset.Package {
	if p == "" || pathIdx == nil {
		return nil
	}
	if pkgs, ok := pathIdx[p]; ok {
		return pkgs
	}
	// Symlinked or versioned library paths (libssl.so.3 -> libssl.so.3.0.2)
	// resolve to a prefix of a known location often enough to be worth one
	// cheap fallback. Anything looser produces cross-package mis-attribution.
	for known, pkgs := range pathIdx {
		if strings.HasPrefix(p, known) && len(p) > len(known) && p[len(known)] == '.' {
			return pkgs
		}
	}
	return nil
}

func filePath(ev runtimeevent.Event) string {
	if ev.File == nil {
		return ""
	}
	if ev.File.InContainerPath != "" {
		return ev.File.InContainerPath
	}
	return ev.File.Path
}

func processName(ev runtimeevent.Event) string {
	if ev.Process.Exe != "" {
		return ev.Process.Exe
	}
	return ev.Process.Comm
}

func samePackage(a, b asset.Package) bool {
	return a.Name == b.Name && a.Version == b.Version && a.Type == b.Type
}

func rank(k finding.EvidenceKind) int {
	switch k {
	case finding.EvidenceListening:
		return 5
	case finding.EvidenceEgress:
		return 4
	case finding.EvidenceExecuted:
		return 3
	case finding.EvidenceLoaded:
		return 2
	case finding.EvidenceOpened:
		return 1
	}
	return 0
}

// Apply returns a copy of the findings with Reachability and Evidence filled
// in. Findings are not mutated in place so that a re-correlation against a
// different observation window is a pure function of its inputs.
func (r *Result) Apply(findings []finding.Finding) []finding.Finding {
	out := make([]finding.Finding, len(findings))
	copy(out, findings)
	for i := range out {
		f := &out[i]
		if f.Package == nil {
			continue
		}
		k := key(f.Asset, f.Package.PackageID)
		ev := r.Evidence[k]
		f.Evidence = ev
		f.Reachability = reachability(r.Coverage[f.Asset], ev)
		f.Drift = r.drift[k]
	}
	return out
}

func reachability(cov Coverage, ev []finding.Evidence) finding.Reachability {
	best := finding.ReachabilityUnobserved
	for _, e := range ev {
		switch e.Kind {
		case finding.EvidenceListening:
			return finding.ReachabilityExposed
		case finding.EvidenceExecuted:
			if best != finding.ReachabilityExposed {
				best = finding.ReachabilityExecuted
			}
		case finding.EvidenceLoaded, finding.EvidenceOpened, finding.EvidenceEgress:
			if best == finding.ReachabilityUnobserved || best == finding.ReachabilityInstalled {
				best = finding.ReachabilityLoaded
			}
		}
	}
	if best != finding.ReachabilityUnobserved {
		return best
	}
	// No evidence for this package. Only claim "installed but unused" when the
	// asset was watched, the window was long enough, and nothing was dropped.
	if cov.Observed && !cov.Lossy && cov.Duration() >= MinCoverage {
		return finding.ReachabilityInstalled
	}
	return finding.ReachabilityUnobserved
}

func earliest(a, b time.Time) time.Time {
	if a.IsZero() || (!b.IsZero() && b.Before(a)) {
		return b
	}
	return a
}

func latest(a, b time.Time) time.Time {
	if b.After(a) {
		return b
	}
	return a
}
