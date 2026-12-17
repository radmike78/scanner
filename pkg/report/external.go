package report

import (
	"bytes"
	"crypto/sha256"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/radmike78/scanner/pkg/control"
	"github.com/radmike78/scanner/pkg/vex"
)

// ImportedEvidence records unverified statements separately from engine runs.
// A product-level VEX claim cannot change package applicability or sign a review.
type ImportedEvidence struct {
	File       *FileInventory    `json:"file_inventory,omitempty"`
	Manifest   string            `json:"manifest"`
	Sources    map[string]string `json:"sources"`
	Packages   []component       `json:"packages,omitempty"`
	Statements []VEXClaim        `json:"statements,omitempty"`
}
type VEXClaim struct {
	Advisory string    `json:"advisory"`
	Status   string    `json:"status"`
	Author   string    `json:"author"`
	At       time.Time `json:"at"`
}

var invalidExternal = errors.New("unsupported or ambiguous external document, check manifest, package identities and capture time")

func (v *ImportedEvidence) valid(w workload, at time.Time) bool {
	if v == nil {
		return true
	}
	if v.File != nil {
		if w.Kind != "software_artifact" || !v.File.valid() || len(w.Runs) > 1 || v.File.Captured.IsZero() || v.File.Captured.After(at) || len(v.Statements) != 0 || len(v.Sources) > 3 {
			return false
		}
		if len(w.Runs) == 1 {
			r := w.Runs[0]
			if r.Engine != "krino" || r.Status != "partial" || r.SourceHash == "" || !imageHash(r.Feed) || r.Version == "" || r.Lineage == "" || !v.File.Captured.Before(at) || len(v.Sources) != 3 {
				return false
			}
		} else if !v.File.Captured.Equal(at) {
			return false
		}
		for k := range v.Sources {
			if k != "syft" && k != "cyclonedx" && k != "spdx" {
				return false
			}
		}
		items, err := v.File.items()
		if err != nil || !slices.Equal(items, v.Packages) {
			return false
		}
	} else if w.Kind != "container" || v.Sources["syft"] != "" {
		return false
	}
	if v.Manifest != w.ID || !strings.HasPrefix(v.Manifest, "sha256:") || !imageHash(v.Manifest[7:]) || len(v.Sources) == 0 || len(v.Packages) > maxObservations || len(v.Statements) > 2000 {
		return false
	}
	if _, err := indexComponents(v.Packages); err != nil {
		return false
	}
	for name, hash := range v.Sources {
		if !imageHash(hash) {
			return false
		}
		switch name {
		case "syft", "cyclonedx", "spdx":
			if len(v.Packages) == 0 && v.File == nil {
				return false
			}
		case "openvex":
			if len(v.Statements) == 0 {
				return false
			}
		case "xccdf", "oval":
			if w.Posture == nil || !slices.ContainsFunc(w.Posture.Controls, func(c ControlEvidence) bool { return c.Digest == hash }) {
				return false
			}
		case "krino", "clair", "trivy", "grype":
			if !slices.ContainsFunc(w.Runs, func(r run) bool { return r.Engine == name && r.SourceHash == hash && r.Status == "partial" }) {
				return false
			}
		default:
			return false
		}
	}
	for _, s := range v.Statements {
		if v.Sources["openvex"] == "" || !label(s.Advisory) || !label(s.Author) || s.At.IsZero() || s.At.After(at) || !slices.Contains([]string{"affected", "fixed", "not_affected", "under_investigation"}, s.Status) {
			return false
		}
	}
	return true
}

func (v *ImportedEvidence) openVEX(b []byte, at time.Time) error {
	var d vex.Document
	// Reject narrower scope (e.g. subcomponents) instead of widening a claim.
	if json.Unmarshal(b, &d, json.RejectUnknownMembers(true)) != nil || d.Context != vex.Context || !label(d.ID) || !label(d.Author) || d.Version < 1 || d.Timestamp.IsZero() || d.Timestamp.After(at) || len(d.Statements) == 0 || len(d.Statements) > 2000 {
		return invalidExternal
	}
	for _, s := range d.Statements {
		if len(s.Products) != 1 || s.Products[0].ID != v.Manifest || s.Timestamp.After(d.Timestamp) ||
			s.Status == "not_affected" && s.Justification == "" && strings.TrimSpace(s.ImpactStatement) == "" ||
			s.Status == "affected" && strings.TrimSpace(s.ActionStatement) == "" {
			return invalidExternal
		}
		when := s.Timestamp
		if when.IsZero() {
			when = d.Timestamp
		}
		v.Statements = append(v.Statements, VEXClaim{s.Vulnerability.Name, string(s.Status), d.Author, when})
	}
	return nil
}

// expandFiles resolves inventory before any report, independent of upload order.
// Filenames and document URLs are never dereferenced. The original bytes are
// retained in the results envelope, not reserialized as scanner output.
func (a *resultAsset) expandFiles(w *workload, at time.Time) error {
	if len(a.Documents) == 0 {
		return nil
	}
	v := &ImportedEvidence{Manifest: a.ID, Sources: map[string]string{}}
	w.Imported = v
	for _, name := range slices.Sorted(maps.Keys(a.Documents)) {
		b := a.Documents[name]
		if len(b) == 0 || (name != "xccdf" && name != "oval" && checkComplexity(b) != nil) {
			return invalidExternal
		}
		digest := fmt.Sprintf("%x", sha256.Sum256(b))
		v.Sources[name] = digest
		switch name {
		case "spdx", "cyclonedx", "syft":
			file, err := fileSBOM(name, b, a.ID)
			if err != nil {
				return err
			}
			if file != nil {
				if len(a.Components) > 0 || len(a.Documents) > 3 {
					return invalidExternal
				}
				if v.File != nil {
					if file.Name != v.File.Name || len(file.Packages) != len(v.File.Packages) {
						return invalidExternal
					}
					prev := map[string]FilePackage{}
					for _, p := range v.File.Packages {
						prev[p.PURL] = p
					}
					for _, p := range file.Packages {
						other, ok := prev[p.PURL]
						if !ok || other.Name != p.Name || other.Version != p.Version {
							return invalidExternal
						}
						delete(prev, p.PURL)
					}
					gaps := max(file.Gaps, v.File.Gaps)
					if name != "syft" {
						file = v.File
					}
					file.Gaps = gaps
				}
				v.File = file
				w.Kind = "software_artifact"
				continue
			}
			if v.File != nil {
				return invalidExternal
			}
			items, err := readSBOM(name, b, a.ID)
			if err != nil {
				return err
			}
			if len(a.Components) > 0 {
				idx, err := indexComponents(a.Components)
				if err != nil || len(items) != len(a.Components) {
					return invalidExternal
				}
				for _, c := range items {
					if idx.byCoord[coordinate{c.Type, c.Name, c.Version}].ID == "" {
						return invalidExternal
					}
				}
			} else {
				a.Components = items
			}
		case "openvex":
			if err := v.openVEX(b, at); err != nil {
				return err
			}
		case "xccdf", "oval":
			claims, err := control.Parse(b, name, a.ID)
			if err != nil {
				return err
			}
			if w.Posture == nil {
				w.Posture = &Posture{}
			}
			for _, c := range claims {
				w.Posture.Controls = append(w.Posture.Controls, ControlEvidence{Framework: c.Framework, ID: c.ID, Method: c.Method, Result: c.Result, Digest: digest})
			}
		case "krino", "clair", "trivy", "grype":
			r := resultRun{importedAt: at, Engine: name, Status: "partial", Report: b}
			if name == "trivy" || name == "grype" {
				var version struct {
					Trivy struct {
						Version string `json:"Version"`
					} `json:"Trivy"`
					Descriptor struct {
						Version string `json:"version"`
					} `json:"descriptor"`
				}
				if json.Unmarshal(b, &version) != nil {
					return invalidExternal
				}
				r.Version = version.Descriptor.Version
				if name == "trivy" {
					r.Version = version.Trivy.Version
				}
			}
			a.Runs = append(a.Runs, r)
		default:
			return invalidExternal
		}
	}
	if v.File != nil {
		v.File.Captured = at
		if len(a.Runs) > 0 {
			if a.InventoryAt.IsZero() || len(a.Runs) != 1 || len(a.Documents) != 3 || a.Runs[0].Report == nil {
				return invalidExternal
			}
			v.File.Captured = a.InventoryAt
		} else if !a.InventoryAt.IsZero() {
			return invalidExternal
		}
		var err error
		a.Components, err = v.File.items()
		if err != nil {
			return err
		}
	}
	if len(a.Runs) > 0 && len(a.Components) == 0 {
		return errors.New("attach a matching package SBOM or explicit components for scanner reports")
	}
	if b, ok := a.Documents["clair"]; ok {
		var d clairReport
		if json.Unmarshal(b, &d) != nil {
			return invalidExternal
		}
		type pair struct{ name, version string }
		ids := map[pair]string{}
		for k, p := range d.Packages {
			key := pair{p.Name, p.Version}
			if _, seen := ids[key]; seen {
				ids[key] = ""
			} else {
				ids[key] = k
			}
		}
		used := map[string]bool{}
		for i, c := range a.Components {
			id := ids[pair{c.Name, c.Version}]
			if c.ClairID == "" && id != "" {
				if used[id] {
					return invalidExternal
				}
				a.Components[i].ClairID = id
				used[id] = true
			}
		}
	}
	v.Packages = a.Components
	return nil
}

// ImportFiles uses the same bounded result exchange as the local dashboard.
func ImportFiles(manifest, app string, at time.Time, docs map[string][]byte, out io.Writer) (int, error) {
	return ResultScope{}.ImportFiles(manifest, app, at, docs, out)
}

// ImportFiles enforces the same operator scope on separate local documents.
func (scope ResultScope) ImportFiles(manifest, app string, at time.Time, docs map[string][]byte, out io.Writer) (int, error) {
	if len(docs) == 0 || len(docs) > 9 {
		return 0, invalidExternal
	}
	remaining := maxSnapshotBytes
	for k, b := range docs {
		if !engineName.MatchString(k) || len(b) > remaining {
			return 0, invalidExternal
		}
		remaining -= len(b)
	}
	raw, err := json.Marshal(resultDocument{Schema: "krino.results/v1", Captured: at, Assets: []resultAsset{{ID: manifest, App: app, Documents: docs}}}, json.Deterministic(true))
	if err != nil {
		return 0, invalidExternal
	}
	return scope.ImportResults(bytes.NewReader(raw), out)
}
