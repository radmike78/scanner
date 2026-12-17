package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"time"

	"github.com/radmike78/scanner/internal/platform"
	"github.com/radmike78/scanner/pkg/collect"
	"github.com/radmike78/scanner/pkg/report"
)

type submission struct {
	Profile     string    `json:"profile_id,omitempty"`
	Admission   string    `json:"admission,omitempty"`
	Scope       string    `json:"scope,omitempty"`
	Technology  string    `json:"technology,omitempty"`
	Category    string    `json:"category,omitempty"`
	Format      string    `json:"format"`
	Application string    `json:"application"`
	Asset       string    `json:"asset"`
	Source      string    `json:"source"`
	Captured    time.Time `json:"captured,omitzero"`
	Data        []byte    `json:"data"`
}

var invalid = errors.New("invalid assessment")

const maxFile = 4 << 20

func prepare(input []byte, now time.Time) (platform.Request, error) {
	return prepareWithProfiles(input, now, nil)
}
func prepareWithProfiles(input []byte, now time.Time, profiles []platform.Profile) (platform.Request, error) {
	var s submission
	var req platform.Request
	if json.Unmarshal(input, &s, json.RejectUnknownMembers(true)) != nil || len(s.Data) == 0 || len(s.Data) > maxFile {
		return req, invalid
	}
	if (s.Category != "" || s.Technology != "") && s.Format != "configuration" {
		return req, invalid
	}
	if s.Admission != "" && !(s.Format == "pod" && s.Admission == "restricted-linux-1.22+" || s.Format == "openshift" && s.Admission == "restricted-v2-4.18") {
		return req, invalid
	}
	if s.Scope != "" && (s.Category != "" || s.Format == "results" || s.Format == "bundle" || s.Format == "snapshot") {
		return req, invalid
	}
	var profile *platform.Profile
	var selection report.ResultScope
	if s.Profile != "" {
		for i := range profiles {
			if profiles[i].ID == s.Profile {
				profile = &profiles[i]
			}
		}
		if profile == nil || s.Format != "results" {
			return req, invalid
		}
		var e error
		selection, e = report.SelectScanners(profile.Scanners)
		if e != nil {
			return req, invalid
		}
	}
	body := s.Data
	format := "snapshot"
	var err error
	switch s.Format {
	case "configuration":
		body, err = report.ConfigurationProfile(body, s.Category, s.Technology)
	case "snapshot":
	case "results":
		format = "results"
	case "bundle":
		body, err = report.BundleSnapshot(bytes.NewReader(body))
	default:
		body, err = s.project(now)
	}
	if err == nil && s.Scope != "" {
		profile := scopeCategories(s.Scope)
		if profile == nil {
			return req, invalid
		}
		// Only rewrite projections created above. Never rewrite original evidence.
		var fields map[string]jsontext.Value
		if err = json.Unmarshal(body, &fields); err == nil {
			fields["assessment_profile"], err = json.Marshal(profile)
			if err == nil {
				body, err = json.Marshal(fields, json.Deterministic(true))
			}
		}
	}
	if err != nil || len(body) > maxFile {
		return req, invalid
	}
	// Validate before retaining anything, including unknown fields. The worker
	// independently verifies the stored bytes. Uploaded revisions are untrusted
	// and never used for reuse across jobs.
	normalized := body
	if format == "results" {
		var out bytes.Buffer
		if _, err = selection.ImportResults(bytes.NewReader(body), &out); err != nil {
			return req, invalid
		}
		normalized = out.Bytes()
	}
	p, err := report.ReadPortfolio(bytes.NewReader(normalized), false, "")
	if err != nil || p.Captured.After(now) || len(p.Coverage) > 2000 || len(p.Findings) > 2000 || len(p.Checks) > 4000 || len(p.Practices.Results) > 2000 {
		return req, invalid
	}
	if s.Scope != "" {
		applicable := false
		for _, item := range p.Practices.Results {
			if item.Status != "not_assessed" && item.Status != "not_applicable" {
				applicable = true
				break
			}
		}
		if !applicable {
			return req, invalid
		}
	}
	if profile != nil {
		if !profile.Accepts(p) {
			return req, invalid
		}
		return profile.Bind(body)
	}
	feed := fmt.Sprintf("%x", sha256.Sum256(body))
	if s.Format == "oci-archive" {
		feed = policy("oci-archive")
	}
	return platform.Request{Source: body, Format: format, Feed: feed, Need: platform.Budget{CPU: 500, Memory: 256}, Timeout: 180, Attempts: 3}, nil
}

// For individual exports, construct an explicitly incomplete inventory and
// reuse the platform's strict projection and control parsers. Never persist
// an entire pod object, guest package file or inference service document.
func (s submission) project(now time.Time) ([]byte, error) {
	if s.Asset == "" || s.Application == "" || s.Captured.IsZero() || s.Captured.After(now) {
		return nil, invalid
	}
	type obj = map[string]any
	item := obj{"asset": s.Asset}
	kind := "host"
	var packages *bytes.Reader
	control := false
	switch s.Format {
	case "oci-archive":
		a, config, err := collect.OfflineInventory(bytes.NewReader(s.Data), s.Asset, s.Source, maxFile)
		if err != nil {
			return nil, invalid
		}
		return report.InventorySnapshot(a, config, s.Source, s.Application, s.Captured)
	case "vsphere", "oci-config", "oci-layout":
		return report.InfrastructureSnapshot(s.Data, s.Format, s.Asset, s.Application, s.Source, s.Captured)
	case "dpkg-status", "dpkg-query", "rpm-query", "windows-dism":
		osName := "linux"
		if s.Format == "windows-dism" {
			osName = "windows"
		}
		packages = bytes.NewReader(s.Data)
		item["guest"] = obj{"id": s.Asset, "source": "local-file", "platform": "physical", "os": osName, "release": s.Source,
			"package_export": obj{"format": s.Format, "sha256": fmt.Sprintf("%x", sha256.Sum256(s.Data))}}
	case "pod", "openshift", "guest", "inference":
		value := jsontext.Value(s.Data)
		if !value.IsValid() {
			return nil, invalid
		}
		switch s.Format {
		case "pod", "openshift":
			kind = "kubernetes"
			if s.Format == "openshift" {
				kind = "openshift"
			}
			item["pod"] = obj{"cluster": s.Source, "object": value}
		case "guest":
			kind = "vm"
			item["guest"] = value
		case "inference":
			kind = "ai_workload"
			item["inference"] = value
		}
	case "xccdf", "oval", "ckl", "oscal", "poam":
		control = true
		kind = "control_subject"
	default:
		return nil, invalid
	}
	asset := obj{"id": s.Asset, "application": s.Application, "kind": kind, "expected": []string{"vulnerability-assessment"}, "runs": []obj{}}
	if s.Admission != "" {
		// Admission scope is supplied by the operator, never inferred from the
		// client binary, a container image tag or a missing security context.
		cfg := report.Configuration{Values: map[string]string{}}
		if s.Format == "openshift" {
			cfg.Version = "4.18"
			cfg.Attested = []string{"restricted_v2"}
		} else {
			cfg.Attested = []string{"restricted_linux", "restricted_linux_122"}
		}
		for _, k := range cfg.Attested {
			cfg.Values[k] = "true"
		}
		asset["configuration"] = cfg
	}
	base, err := json.Marshal(obj{"schema": "krino.snapshot/v1", "captured_at": s.Captured, "assets": []obj{asset}}, json.Deterministic(true))
	if err != nil {
		return nil, err
	}
	if control {
		return report.AttachControls(bytes.NewReader(base), bytes.NewReader(s.Data), s.Format, s.Asset)
	}
	collection, err := json.Marshal(obj{"schema": "krino.collection/v1", "snapshot_sha256": fmt.Sprintf("%x", sha256.Sum256(base)), "items": []obj{item}}, json.Deterministic(true))
	if err != nil {
		return nil, err
	}
	if packages != nil {
		return report.CollectWithPackages(bytes.NewReader(base), bytes.NewReader(collection), packages)
	}
	return report.CollectEvidence(bytes.NewReader(base), bytes.NewReader(collection))
}

// scopeCategories maps guided assessments to existing policy categories.
// Saved scanner runs and coverage records always retain their original scope.
func scopeCategories(scope string) []string {
	switch scope {
	case "security":
		return []string{"hardening"}
	case "practices":
		return []string{"vendor", "industry", "operations", "performance", "resilience", "recovery", "lifecycle"}
	case "compliance":
		return []string{"compliance"}
	default:
		return nil
	}
}
