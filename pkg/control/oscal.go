package control

import (
	"bytes"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"io"
	"regexp"
)

type reference struct {
	ID string `json:"observation-uuid"`
}
type subject struct {
	ID   string `json:"subject-uuid"`
	Kind string `json:"type"`
}
type evidence struct {
	ID       string    `json:"uuid"`
	Subjects []subject `json:"subjects"`
}
type finding struct {
	ID         string      `json:"uuid"`
	References []reference `json:"related-observations"`
	Target     struct {
		ID     string `json:"target-id"`
		Kind   string `json:"type"`
		Status struct {
			State string `json:"state"`
		} `json:"status"`
	} `json:"target"`
}
type results struct {
	ID           string     `json:"uuid"`
	Observations []evidence `json:"observations"`
	Findings     []finding  `json:"findings"`
}
type action struct {
	ID         string      `json:"uuid"`
	References []reference `json:"related-observations"`
}
type oscalDocument struct {
	ID       string `json:"uuid"`
	Metadata struct {
		Version string `json:"oscal-version"`
	} `json:"metadata"`
	Results      []results  `json:"results"`
	Observations []evidence `json:"observations"`
	Actions      []action   `json:"poam-items"`
}

var oscalVersion = regexp.MustCompile(`^1\.[0-9]{1,3}\.[0-9]{1,3}$`)
var uuid = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)

// ParseOSCAL projects one subject at a time. Do not infer the subject from a
// document title or follow an SSP link. Every item must resolve locally.
func ParseOSCAL(raw []byte, format, target string) ([]Claim, error) {
	if len(raw) > 4<<20 || !uuid.MatchString(target) {
		return nil, Invalid
	}
	dec := jsontext.NewDecoder(bytes.NewReader(raw))
	for n := 0; ; n++ {
		_, err := dec.ReadToken()
		if err == io.EOF {
			break
		}
		if err != nil || n >= 200000 || dec.StackDepth() > 32 {
			return nil, Invalid
		}
	}
	var roots map[string]jsontext.Value
	if json.Unmarshal(raw, &roots) != nil || len(roots) != 1 {
		return nil, Invalid
	}
	var d oscalDocument
	key := "assessment-results"
	if format == "poam" {
		key = "plan-of-action-and-milestones"
	} else if format != "oscal" {
		return nil, Invalid
	}
	if json.Unmarshal(roots[key], &d) != nil || !oscalVersion.MatchString(d.Metadata.Version) || !uuid.MatchString(d.ID) {
		return nil, Invalid
	}
	used := map[string]bool{d.ID: true}
	observations := d.Observations
	if format == "oscal" {
		if len(d.Results) != 1 || len(d.Observations) != 0 || len(d.Actions) != 0 {
			return nil, Invalid
		}
		r := d.Results[0]
		if !uuid.MatchString(r.ID) || used[r.ID] {
			return nil, Invalid
		}
		used[r.ID] = true
		observations = r.Observations
	} else if len(d.Results) != 0 {
		return nil, Invalid
	}
	refs := map[string]bool{}
	for _, o := range observations {
		if !uuid.MatchString(o.ID) || used[o.ID] || len(o.Subjects) != 1 || o.Subjects[0].ID != target || (o.Subjects[0].Kind != "component" && o.Subjects[0].Kind != "inventory-item") {
			return nil, Invalid
		}
		used[o.ID] = true
		refs[o.ID] = true
	}
	check := func(id string, links []reference) bool {
		if !uuid.MatchString(id) || used[id] || len(links) == 0 {
			return false
		}
		used[id] = true
		for _, link := range links {
			if !refs[link.ID] {
				return false
			}
		}
		return true
	}
	var claims []Claim
	if format == "oscal" {
		seen := map[string]bool{}
		for _, f := range d.Results[0].Findings {
			t := f.Target
			if !check(f.ID, f.References) || t.ID == "" || len(t.ID) > 256 || seen[t.ID] || (t.Kind != "objective-id" && t.Kind != "statement-id") || (t.Status.State != "satisfied" && t.Status.State != "not-satisfied") {
				return nil, Invalid
			}
			seen[t.ID] = true
			claims = append(claims, Claim{"OSCAL", t.ID, "assessment", t.Status.State})
		}
	} else {
		for _, a := range d.Actions {
			if !check(a.ID, a.References) {
				return nil, Invalid
			}
			claims = append(claims, Claim{"OSCAL", a.ID, "poam", "recorded"})
		}
	}
	if len(claims) == 0 || len(claims) > 256 {
		return nil, Invalid
	}
	return claims, nil
}
